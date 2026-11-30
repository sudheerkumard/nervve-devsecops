# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Mobile application security: Android and iOS source code, build files, backend rules, and built apps (APK, AAB, IPA).

Mapped to OWASP MASVS v2 (STORAGE, CRYPTO, AUTH, NETWORK, PLATFORM, CODE, RESILIENCE, PRIVACY) and the OWASP Mobile
Top 10 (2024). Rules NM-MOB-0xx. Original work: not derived from any third-party rule registry.

  Source     Kotlin/Java (Android), Swift/Objective-C (iOS), Dart (Flutter), JavaScript/TypeScript (React Native):
             WebView exposure, disabled TLS validation, insecure storage of tokens, sensitive logging, world-readable
             files, mutable PendingIntents, dynamic code loading, hard-coded keys, weak biometric checks
  Build      build.gradle(.kts): debuggable release, no code shrinking, signing passwords, very old minSdk
  Backend    Firebase Realtime Database and Cloud Firestore / Storage rules open to everyone
  Binaries   APK / AAB: the compiled AndroidManifest (binary XML decoded here), debug-only signing, v1-only signing,
             secrets and plain-HTTP endpoints in dex, resources, JavaScript bundles and native libraries, bundled library
             versions (for dependency matching), shipped source maps.
             IPA: Info.plist (App Transport Security), development or ad-hoc provisioning (get-task-allow), secrets and
             plain-HTTP endpoints in the app binary and resources.

Archives are read in memory, size-capped, and never extracted to disk or executed.
"""
from __future__ import annotations

import os
import plistlib
import re
import struct
import tempfile
import zipfile

SKIP = {".git", "node_modules", "vendor", ".venv", "venv", "dist", "build", "target", "__pycache__", "Pods", ".gradle",
        ".dart_tool", "DerivedData"}
MAX_TEXT, MAX_ARCHIVE, MAX_ENTRY = 1_000_000, 300 * 1024 * 1024, 40 * 1024 * 1024
SENS = r"(?:pass(?:word|wd|code)?|pwd|pin|secret|token|access_?token|refresh_?token|api_?key|auth|session|otp|cvv|card_?number|ssn|aadhaa?r)"
MASVS = {"STORAGE": "MASVS-STORAGE", "CRYPTO": "MASVS-CRYPTO", "AUTH": "MASVS-AUTH", "NETWORK": "MASVS-NETWORK",
         "PLATFORM": "MASVS-PLATFORM", "CODE": "MASVS-CODE", "RESILIENCE": "MASVS-RESILIENCE", "PRIVACY": "MASVS-PRIVACY"}
# OWASP Mobile Top 10 (2024)
M10 = {"M1": "Improper Credential Usage", "M2": "Inadequate Supply Chain Security", "M3": "Insecure Authentication/Authorization",
       "M4": "Insufficient Input/Output Validation", "M5": "Insecure Communication", "M6": "Inadequate Privacy Controls",
       "M7": "Insufficient Binary Protections", "M8": "Security Misconfiguration", "M9": "Insecure Data Storage",
       "M10": "Insufficient Cryptography"}

# id: (title, severity, MASVS area, Mobile Top 10, CWE, fix)
RULES = {
    "NM-MOB-001": ("WebView exposes a JavaScript bridge to web content", "high", "PLATFORM", "M4", "CWE-749",
                   "Remove addJavascriptInterface or load only bundled, trusted content in that WebView; on API 17+ annotate only "
                   "the methods that must be callable and validate every argument."),
    "NM-MOB-002": ("WebView allows file access from file URLs", "high", "PLATFORM", "M4", "CWE-200",
                   "Set setAllowFileAccessFromFileURLs/setAllowUniversalAccessFromFileURLs to false (the default) and serve "
                   "local content with WebViewAssetLoader."),
    "NM-MOB-003": ("TLS certificate or hostname validation is disabled", "critical", "NETWORK", "M5", "CWE-295",
                   "Use the platform's default trust checks. Never accept every certificate or hostname, and never proceed "
                   "past SSL errors; use certificate pinning for sensitive endpoints."),
    "NM-MOB-004": ("Files created world-readable or world-writable", "high", "STORAGE", "M9", "CWE-276",
                   "Use MODE_PRIVATE and app-private storage; share files through a FileProvider with explicit permissions."),
    "NM-MOB-005": ("Credential or token stored in plain preferences", "medium", "STORAGE", "M9", "CWE-312",
                   "Store secrets in the Android Keystore / iOS Keychain, or EncryptedSharedPreferences / flutter_secure_storage "
                   "/ react-native-keychain; never in SharedPreferences, UserDefaults or AsyncStorage."),
    "NM-MOB-006": ("Sensitive data written to the device log", "medium", "STORAGE", "M6", "CWE-532",
                   "Remove the log statement or redact the value; strip debug logging from release builds (R8/ProGuard rules, "
                   "#if DEBUG)."),
    "NM-MOB-007": ("Sensitive data written to shared external storage", "medium", "STORAGE", "M9", "CWE-922",
                   "Write sensitive files to app-private internal storage; external storage is readable by other apps."),
    "NM-MOB-008": ("PendingIntent created without FLAG_IMMUTABLE", "medium", "PLATFORM", "M8", "CWE-927",
                   "Pass PendingIntent.FLAG_IMMUTABLE (or FLAG_MUTABLE only with an explicit intent) so other apps cannot "
                   "rewrite the intent."),
    "NM-MOB-009": ("Hard-coded encryption key in app code", "high", "CRYPTO", "M10", "CWE-321",
                   "Generate keys in the Android Keystore / iOS Secure Enclave; anything compiled into the app can be extracted."),
    "NM-MOB-010": ("Code loaded dynamically from outside the app package", "high", "CODE", "M7", "CWE-494",
                   "Ship code inside the signed package; if dynamic loading is unavoidable, load only from app-private storage "
                   "and verify a signature first."),
    "NM-MOB-011": ("Sensitive data placed on the clipboard", "low", "STORAGE", "M6", "CWE-200",
                   "Do not copy secrets to the clipboard; on Android 13+ mark clip data as sensitive (EXTRA_IS_SENSITIVE)."),
    "NM-MOB-012": ("Biometric check not bound to a cryptographic key", "medium", "AUTH", "M3", "CWE-287",
                   "Use BiometricPrompt with a CryptoObject (Android) or Keychain access control with biometryCurrentSet (iOS); a "
                   "bare yes/no result can be bypassed on a compromised device."),
    "NM-MOB-013": ("Release build without code shrinking or obfuscation", "low", "RESILIENCE", "M7", "CWE-656",
                   "Enable minifyEnabled true (R8) for release builds."),
    "NM-MOB-014": ("Release build type is debuggable", "high", "RESILIENCE", "M8", "CWE-489",
                   "Set debuggable false for release build types."),
    "NM-MOB-015": ("Signing keystore password in the build file", "high", "STORAGE", "M1", "CWE-798",
                   "Read signing passwords from environment variables or a CI secret, never from build.gradle."),
    "NM-MOB-016": ("Very old minimum Android version", "low", "PLATFORM", "M8", "CWE-1104",
                   "Raise minSdk to at least 23 so the app gets runtime permissions, a hardware-backed keystore and modern TLS."),
    "NM-MOB-020": ("Keychain item readable while the device is locked", "high", "STORAGE", "M9", "CWE-311",
                   "Use kSecAttrAccessibleWhenUnlockedThisDeviceOnly (or AfterFirstUnlockThisDeviceOnly for background use)."),
    "NM-MOB-022": ("Deprecated UIWebView in use", "medium", "PLATFORM", "M8", "CWE-477",
                   "Replace UIWebView with WKWebView (App Store no longer accepts UIWebView)."),
    "NM-MOB-030": ("Firebase / cloud backend rules allow public access", "high", "PLATFORM", "M8", "CWE-284",
                   "Require request.auth (and ownership checks) in database.rules.json, firestore.rules and storage.rules."),
    "NM-MOB-031": ("React Native WebView accepts any origin", "medium", "PLATFORM", "M4", "CWE-346",
                   "Restrict originWhitelist to your own domains and do not inject JavaScript into untrusted pages."),
    "NM-MOB-040": ("App is signed only with the Android debug certificate", "high", "CODE", "M7", "CWE-347",
                   "Sign release builds with your release key (Play App Signing); debug-signed apps can be replaced by anyone."),
    "NM-MOB-041": ("APK uses only the v1 (JAR) signature scheme", "medium", "CODE", "M7", "CWE-347",
                   "Enable APK Signature Scheme v2/v3 (default in current build tools); v1-only APKs are exposed to Janus "
                   "(CVE-2017-13156) on old devices."),
    "NM-MOB-042": ("Secret embedded in the built app", "high", "STORAGE", "M1", "CWE-798",
                   "Rotate the credential and remove it from the app; anything in the package can be extracted. Call your "
                   "backend instead and keep provider keys there."),
    "NM-MOB-043": ("Plain-HTTP endpoint embedded in the built app", "medium", "NETWORK", "M5", "CWE-319",
                   "Use HTTPS for every endpoint and keep cleartext disabled in the network security configuration / ATS."),
    "NM-MOB-044": ("Source maps or debug symbols shipped in the app", "low", "RESILIENCE", "M7", "CWE-540",
                   "Exclude *.map and debug symbol files from release packages; upload them to your crash reporter instead."),
    "NM-MOB-045": ("iOS app built with a development or ad-hoc provisioning profile", "high", "RESILIENCE", "M8", "CWE-489",
                   "Distribute builds signed with an App Store or Enterprise distribution profile (get-task-allow false)."),
    "NM-MOB-046": ("App Transport Security exception allows plain HTTP", "medium", "NETWORK", "M5", "CWE-319",
                   "Remove NSExceptionAllowsInsecureHTTPLoads (or NSAllowsArbitraryLoads) and serve the domain over HTTPS."),
}

# (rule, file kinds, pattern, extra guard)
SOURCE = [
    ("NM-MOB-001", ("android",), r"\baddJavascriptInterface\s*\(", None),
    ("NM-MOB-002", ("android",), r"(?:\bsetA|\ba)llow(?:File|Universal)AccessFromFileURLs\s*(?:\(\s*true|=\s*true)", None),
    ("NM-MOB-003", ("android",), r"\bhandler\.proceed\s*\(\s*\)|ALLOW_ALL_HOSTNAME_VERIFIER|setHostnameVerifier\s*\(\s*(?:\{[^}]*->\s*true|\(\s*\w*\s*,\s*\w*\s*\)\s*->\s*true)|"
                                    r"HostnameVerifier\s*\{[^}]*return\s+true|verify\s*\([^)]*\)\s*(?:\{\s*return\s+true|:\s*Boolean\s*=\s*true)|"
                                    r"checkServerTrusted\s*\([^)]*\)\s*(?:\{\s*\}|throws\s+\w+\s*\{\s*\}|\{\s*//[^\n]*\n\s*\})", None),
    ("NM-MOB-003", ("ios",), r"allowsAnyHTTPSCertificateForHost|allowInvalidCertificates\s*=\s*(?:YES|true)|validatesDomainName\s*=\s*(?:NO|false)|"
                                r"completionHandler\s*\(\s*\.useCredential\s*,\s*URLCredential\s*\(\s*trust:\s*\w+(?:\.protectionSpace)?\.serverTrust!?\s*\)\s*\)|"
                                r"kSecTrustResultProceed|disableEvaluation\s*\(", None),
    ("NM-MOB-003", ("flutter",), r"badCertificateCallback\s*=\s*\([^)]*\)\s*(?:=>\s*true|\{\s*return\s+true)", None),
    ("NM-MOB-003", ("rn",), r"rejectUnauthorized\s*:\s*false|trustAllCerts|sslPinning\s*:\s*false", None),
    ("NM-MOB-004", ("android",), r"\bMODE_WORLD_(?:READABLE|WRITEABLE)\b|setReadable\s*\(\s*true\s*,\s*false\s*\)|setWritable\s*\(\s*true\s*,\s*false\s*\)", None),
    ("NM-MOB-005", ("android",), r"(?i)\.put(?:String|StringSet)\s*\(\s*\"[\w.-]*" + SENS + r"[\w.-]*\"", r"EncryptedSharedPreferences"),
    ("NM-MOB-005", ("ios",), r"(?i)UserDefaults(?:\.standard)?\s*\.set\s*\([^)]*forKey:\s*\"[\w.-]*" + SENS + r"[\w.-]*\"|"
                                r"(?i)\[\[NSUserDefaults\s+standardUserDefaults\]\s+setObject:[^\]]*forKey:\s*@\"[\w.-]*" + SENS, None),
    ("NM-MOB-005", ("flutter",), r"(?i)prefs\.set(?:String|StringList)\s*\(\s*['\"][\w.-]*" + SENS + r"[\w.-]*['\"]|SharedPreferences[\s\S]{0,200}?set(?:String)\s*\(\s*['\"][\w.-]*" + SENS, r"flutter_secure_storage|FlutterSecureStorage"),
    ("NM-MOB-005", ("rn",), r"(?i)AsyncStorage\.(?:setItem|multiSet)\s*\(\s*['\"`][\w.@-]*" + SENS + r"[\w.-]*['\"`]", None),
    ("NM-MOB-006", ("android",), r"(?i)\bLog\.[vdiwe]\s*\([^;\n]*\b" + SENS + r"\w*\b", None),
    ("NM-MOB-006", ("ios",), r"(?i)\b(?:NSLog|print|debugPrint|os_log)\s*\([^\n]*\b" + SENS + r"\w*\b", None),
    ("NM-MOB-006", ("flutter",), r"(?i)\b(?:print|debugPrint|log)\s*\([^\n]*\$\{?\w*" + SENS + r"\w*", None),
    ("NM-MOB-007", ("android",), r"getExternalStorageDirectory\s*\(|getExternalStoragePublicDirectory\s*\(", None),
    ("NM-MOB-008", ("android",), r"PendingIntent\.get(?:Activity|Broadcast|Service|ForegroundService)\s*\((?![^;]*FLAG_IMMUTABLE)(?![^;]*FLAG_MUTABLE)[^;]*\)", None),
    ("NM-MOB-009", ("android",), r"SecretKeySpec\s*\(\s*\"[^\"]{8,}\"\s*\.(?:getBytes|toByteArray)|IvParameterSpec\s*\(\s*\"[^\"]{8,}\"", None),
    ("NM-MOB-009", ("ios",), r"(?i)(?:kCCKey|SymmetricKey\s*\(\s*data:\s*\"[^\"]{8,}\"|let\s+\w*(?:key|iv)\w*\s*(?::\s*String)?\s*=\s*\"[A-Za-z0-9+/=]{16,}\")", None),
    ("NM-MOB-010", ("android",), r"\bnew\s+DexClassLoader\s*\(|\bDexClassLoader\s*\(|\bInMemoryDexClassLoader\s*\(|Runtime\.getRuntime\(\)\.exec\s*\(\s*\"su\"", None),
    ("NM-MOB-011", ("android",), r"(?i)setPrimaryClip\s*\([^;]*" + SENS, None),
    ("NM-MOB-011", ("ios",), r"(?i)UIPasteboard\.general\.(?:string|setValue)\s*[=(][^\n]*" + SENS, None),
    ("NM-MOB-012", ("android",), r"\.authenticate\s*\(\s*promptInfo\s*\)|\.authenticate\s*\(\s*\w*[Pp]rompt\w*\s*\)", r"CryptoObject"),
    ("NM-MOB-012", ("ios",), r"\.evaluatePolicy\s*\(\s*\.deviceOwnerAuthentication(?:WithBiometrics)?", r"SecAccessControlCreateWithFlags|biometryCurrentSet"),
    ("NM-MOB-020", ("ios",), r"\bkSecAttrAccessibleAlways(?:ThisDeviceOnly)?\b", None),
    ("NM-MOB-022", ("ios",), r"\bUIWebView\b", None),
    ("NM-MOB-031", ("rn",), r"originWhitelist\s*=\s*\{\s*\[\s*['\"]\*['\"]\s*\]\s*\}", None),
]
SOURCE_RX = [(rid, kinds, re.compile(rx.replace("(?i)", ""), re.M | (re.I if "(?i)" in rx else 0)), re.compile(g) if g else None)
             for rid, kinds, rx, g in SOURCE]


def _f(rid, rel, line, repo, ev, **kw):
    title, sev, area, top, cwe, fix = RULES[rid]
    return {"engine": "mobile", "rule_id": rid, "title": kw.pop("title", title), "severity": kw.pop("severity", sev),
            "cwe": cwe, "repo": repo, "file": rel, "line": line, "evidence": str(ev)[:200], "remediation": fix,
            "category": "mobile", "masvs": MASVS[area], "owasp_mobile": f"{top}:2024 {M10[top]}", **kw}


def _kind(rel, text):
    ext = os.path.splitext(rel)[1].lower()
    if ext in (".java", ".kt") and re.search(r"^\s*import\s+(android|androidx|com\.google\.android)\.", text, re.M):
        return "android"
    if ext in (".swift", ".m", ".mm"):
        return "ios"
    if ext == ".dart":
        return "flutter"
    if ext in (".js", ".jsx", ".ts", ".tsx") and re.search(r"from\s+['\"]react-native|require\(\s*['\"]react-native", text):
        return "rn"
    return None


def _line(text, pos):
    return text.count("\n", 0, pos) + 1


def source_findings(text, rel, repo):
    kind = _kind(rel, text)
    out = []
    if kind:
        for rid, kinds, rx, guard in SOURCE_RX:
            if kind not in kinds or (guard and guard.search(text)):
                continue
            for m in rx.finditer(text):
                ln = _line(text, m.start())
                src = text.splitlines()[ln - 1].strip() if text else ""
                if src.startswith(("//", "#", "*", "/*")):
                    continue
                out.append(_f(rid, rel, ln, repo, src or m.group(0)))
                break
    return out


def gradle_findings(text, rel, repo):
    out = []
    for rel_block in re.finditer(r"\brelease\s*\{(?P<b>[^{}]*(?:\{[^{}]*\}[^{}]*)*)\}", text):
        b = rel_block.group("b")
        if re.search(r"\b(?:isDebuggable|debuggable)\s*(?:=\s*)?true", b):
            out.append(_f("NM-MOB-014", rel, _line(text, rel_block.start()), repo, "release { debuggable true }"))
        if re.search(r"\b(?:isMinifyEnabled|minifyEnabled)\s*(?:=\s*)?false", b):
            out.append(_f("NM-MOB-013", rel, _line(text, rel_block.start()), repo, "release { minifyEnabled false }"))
    m = re.search(r"\b(?:storePassword|keyPassword)\s*(?:=\s*)?[\"'](?!\$|\{)[^\"']{4,}[\"']", text)
    if m:
        out.append(_f("NM-MOB-015", rel, _line(text, m.start()), repo, m.group(0).split("=")[0].split()[0] + " = …"))
    m = re.search(r"\bminSdk(?:Version)?\s*(?:=\s*)?(\d+)", text)
    if m and int(m.group(1)) < 23:
        out.append(_f("NM-MOB-016", rel, _line(text, m.start()), repo, m.group(0)))
    return out


def backend_rules_findings(text, rel, repo):
    """Firebase Realtime Database (JSON) and Firestore / Cloud Storage rules (rules language)."""
    out = []
    if rel.endswith(".json"):
        m = re.search(r"\"\.(read|write)\"\s*:\s*(true|\"true\")", text)
    else:
        m = re.search(r"allow\s+[\w, ]*(read|write)[\w, ]*\s*(?::\s*if\s+true\s*;|;)", text)
    if m:
        out.append(_f("NM-MOB-030", rel, _line(text, m.start()), repo, m.group(0),
                      severity="critical" if "write" in m.group(0) else "high"))
    return out


# --------------------------------------------------------------------------- Android binary XML (AXML)
ATTR_IDS = {0x0101000f: "debuggable", 0x010104ec: "usesCleartextTraffic", 0x01010280: "allowBackup", 0x01010010: "exported",
            0x01010006: "permission", 0x01010003: "name", 0x0101020c: "minSdkVersion", 0x01010270: "targetSdkVersion",
            0x01010527: "networkSecurityConfig"}
ANDROID_NS = "http://schemas.android.com/apk/res/android"


def _pool(data, off):
    _t, hsz, _sz, count, _styles, flags, s_start, _st = struct.unpack_from("<HHIIIIII", data, off)
    utf8 = bool(flags & 0x100)
    offs = struct.unpack_from(f"<{count}I", data, off + hsz)
    base, out = off + s_start, []
    for o in offs:
        p = base + o
        try:
            if utf8:
                n = data[p]
                p += 2 if n & 0x80 else 1
                b = data[p]
                if b & 0x80:
                    b = ((b & 0x7F) << 8) | data[p + 1]
                    p += 2
                else:
                    p += 1
                out.append(data[p:p + b].decode("utf-8", "replace"))
            else:
                n = struct.unpack_from("<H", data, p)[0]
                p += 2
                if n & 0x8000:
                    n = ((n & 0x7FFF) << 16) | struct.unpack_from("<H", data, p)[0]
                    p += 2
                out.append(data[p:p + 2 * n].decode("utf-16-le", "replace"))
        except (IndexError, struct.error):
            out.append("")
    return out


def decode_axml(data: bytes) -> str | None:
    """Compiled AndroidManifest.xml to readable XML text (attributes with the android: prefix). None if not AXML."""
    if len(data) < 8 or struct.unpack_from("<H", data, 0)[0] != 0x0003:
        return None
    strings, resmap, off, out = [], [], 8, []
    while off + 8 <= len(data):
        typ, hsz, size = struct.unpack_from("<HHI", data, off)
        if size < 8:
            break
        if typ == 0x0001:
            strings = _pool(data, off)
        elif typ == 0x0180:
            resmap = list(struct.unpack_from(f"<{(size - hsz) // 4}I", data, off + hsz))
        elif typ == 0x0102:
            _ns, name, a_start, a_size, a_count = struct.unpack_from("<IIHHH", data, off + 16)
            tag = strings[name] if name < len(strings) else "?"
            attrs = []
            for i in range(a_count):
                ns, an, raw, _vs, _r, vt, vd = struct.unpack_from("<IIIHBBI", data, off + 16 + a_start + i * a_size)
                aname = strings[an] if an < len(strings) else ""
                if not aname and an < len(resmap):
                    aname = ATTR_IDS.get(resmap[an], f"attr{resmap[an]:x}")
                if an < len(resmap) and resmap[an] in ATTR_IDS:
                    aname = ATTR_IDS[resmap[an]]
                prefix = "android:" if ns != 0xFFFFFFFF and ns < len(strings) and strings[ns] == ANDROID_NS else ""
                if vt == 0x03:
                    val = strings[raw] if raw < len(strings) else ""
                elif vt == 0x12:
                    val = "true" if vd else "false"
                elif vt in (0x10, 0x11):
                    val = str(vd)
                elif vt == 0x01:
                    val = f"@0x{vd:08x}"
                else:
                    val = strings[raw] if raw != 0xFFFFFFFF and raw < len(strings) else str(vd)
                attrs.append(f'{prefix}{aname}="{val}"')
            out.append(f"<{tag} {' '.join(attrs)}>")
        elif typ == 0x0103:
            _ns, name = struct.unpack_from("<II", data, off + 16)
            out.append(f"</{strings[name] if name < len(strings) else '?'}>")
        off += size
    return "\n".join(out)


# --------------------------------------------------------------------------- built apps
PRINTABLE = re.compile(rb"[\x20-\x7e]{8,}")
HTTP_URL = re.compile(r"http://(?!localhost|127\.0\.0\.1|10\.0\.2\.2|0\.0\.0\.0|schemas\.|www\.w3\.org|ns\.adobe|"
                      r"xmlpull\.org|apache\.org/xml|purl\.org|java\.sun\.com|xml\.org|example\.)[A-Za-z0-9.-]+\.[a-z]{2,}[^\s\"'<>]*")
TEXT_ENTRIES = re.compile(r"(^classes\d*\.dex$|\.(dex|so|js|json|xml|properties|plist|txt|html|bundle|cfg|conf|ini|yaml|yml)$|"
                          r"^assets/|^res/raw/|^base/(dex|assets|root|lib)/|\.app/[^/]+$)", re.I)


def _strings(data: bytes) -> str:
    return "\n".join(m.group(0).decode("ascii", "ignore") for m in PRINTABLE.finditer(data))


def _secrets_in(texts: dict[str, str], label: str, repo: str) -> list[dict]:
    from . import secrets
    out = []
    with tempfile.TemporaryDirectory() as d:
        names = {}
        for i, (name, text) in enumerate(texts.items()):
            fn = f"e{i}.txt"
            names[fn] = name
            with open(os.path.join(d, fn), "w", encoding="utf-8") as fh:
                fh.write(text)
        for s in secrets.scan_path(d, repo):
            if s.get("rule_id") in ("NM-SEC-011", "NM-SEC-009"):
                continue
            entry = names.get(os.path.basename(s.get("file") or ""), "?")
            out.append(_f("NM-MOB-042", f"{label}!/{entry}", None, repo, s.get("evidence"),
                          title=f"{s['title'].replace(' committed to source', '')} embedded in the built app",
                          severity=s.get("severity", "high"), secret_rule=s.get("rule_id"), validated=s.get("validated"),
                          validation=s.get("validation")))
    return out


def _http_in(texts: dict[str, str], label: str, repo: str) -> list[dict]:
    hosts = {}
    for name, text in texts.items():
        for m in HTTP_URL.finditer(text):
            host = m.group(0).split("/")[2]
            hosts.setdefault(host, (name, m.group(0)))
    if not hosts:
        return []
    sample = ", ".join(sorted(hosts)[:6])
    name, url = next(iter(hosts.values()))
    return [_f("NM-MOB-043", f"{label}!/{name}", None, repo, f"{len(hosts)} host(s): {sample}", plain_http_hosts=sorted(hosts)[:50])]


def analyse_apk(path: str, rel: str, repo: str) -> tuple[list[dict], list[dict]]:
    """Findings and bundled library components for an APK or AAB."""
    from . import config_checks
    out, comps, texts = [], [], {}
    try:
        z = zipfile.ZipFile(path)
    except (zipfile.BadZipFile, OSError):
        return [], []
    with z:
        names = z.namelist()
        mf = next((n for n in names if n in ("AndroidManifest.xml", "base/manifest/AndroidManifest.xml")), None)
        if mf:
            raw = z.read(mf)
            xml = decode_axml(raw) if not raw.lstrip().startswith(b"<") else raw.decode("utf-8", "ignore")
            if xml:
                for f in config_checks.android_manifest(xml, f"{rel}!/{mf}", repo):
                    f.update(engine="mobile", category="mobile", source="compiled manifest")
                    out.append(f)
                m = re.search(r'minSdkVersion="(\d+)"', xml)
                if m and int(m.group(1)) < 23:
                    out.append(_f("NM-MOB-016", f"{rel}!/{mf}", None, repo, f"minSdkVersion {m.group(1)}"))
        certs = [n for n in names if re.match(r"META-INF/[^/]+\.(RSA|DSA|EC)$", n)]
        for c in certs[:3]:
            blob = z.read(c)
            if b"Android Debug" in blob:
                out.append(_f("NM-MOB-040", f"{rel}!/{c}", None, repo, "certificate subject CN=Android Debug"))
                break
        if path.lower().endswith(".apk") and certs:
            with open(path, "rb") as fh:
                fh.seek(max(0, os.path.getsize(path) - 4 * 1024 * 1024))
                tail = fh.read()
            if b"APK Sig Block 42" not in tail:
                out.append(_f("NM-MOB-041", rel, None, repo, "no APK Signing Block (v2/v3) found; only META-INF JAR signature"))
        maps = [n for n in names if n.endswith((".map", ".js.map")) or "/debug/" in n and n.endswith(".so.debug")]
        if maps:
            out.append(_f("NM-MOB-044", f"{rel}!/{maps[0]}", None, repo, f"{len(maps)} file(s), e.g. {maps[0]}"))
        for n in names:
            m = re.match(r"META-INF/(.+?)_(.+?)\.version$", n)
            if m:
                ver = z.read(n).decode("utf-8", "ignore").strip()
                if re.match(r"^\d[\w.+-]*$", ver):
                    comps.append({"ecosystem": "maven", "name": f"{m.group(1)}:{m.group(2)}", "version": ver,
                                  "file": f"{rel}!/{n}", "detection": "binary", "scope": "bundled"})
        total = 0
        for n in names:
            info = z.getinfo(n)
            if not TEXT_ENTRIES.search(n) or info.file_size > MAX_ENTRY or total > MAX_ARCHIVE:
                continue
            total += info.file_size
            data = z.read(n)
            texts[n] = data.decode("utf-8", "ignore") if n.endswith((".js", ".json", ".xml", ".properties", ".txt", ".html", ".bundle")) \
                and not data[:4] == b"\x03\x00\x08\x00" else _strings(data)
    out += _secrets_in(texts, rel, repo) + _http_in(texts, rel, repo)
    return out, comps


def _provision(data: bytes) -> dict:
    s, e = data.find(b"<?xml"), data.find(b"</plist>")
    if s < 0 or e < 0:
        return {}
    try:
        return plistlib.loads(data[s:e + 8])
    except Exception:  # noqa: BLE001 - malformed profile
        return {}


def info_plist_findings(pl: dict, rel: str, repo: str) -> list[dict]:
    out = []
    ats = pl.get("NSAppTransportSecurity") or {}
    if ats.get("NSAllowsArbitraryLoads"):
        out.append(_f("NM-MOB-046", rel, None, repo, "NSAllowsArbitraryLoads = true", title="App Transport Security is disabled"))
    for dom, cfg in (ats.get("NSExceptionDomains") or {}).items():
        if isinstance(cfg, dict) and cfg.get("NSExceptionAllowsInsecureHTTPLoads"):
            out.append(_f("NM-MOB-046", rel, None, repo, f"{dom}: NSExceptionAllowsInsecureHTTPLoads"))
            break
    return out


def analyse_ipa(path: str, rel: str, repo: str) -> list[dict]:
    out, texts = [], {}
    try:
        z = zipfile.ZipFile(path)
    except (zipfile.BadZipFile, OSError):
        return []
    with z:
        names = z.namelist()
        app = next((n.split("/")[1] for n in names if re.match(r"Payload/[^/]+\.app/Info\.plist$", n)), None)
        if not app:
            return []
        base = f"Payload/{app}/"
        try:
            pl = plistlib.loads(z.read(base + "Info.plist"))
        except Exception:  # noqa: BLE001
            pl = {}
        out += info_plist_findings(pl, f"{rel}!/{base}Info.plist", repo)
        if base + "embedded.mobileprovision" in names:
            prov = _provision(z.read(base + "embedded.mobileprovision"))
            ent = prov.get("Entitlements") or {}
            if ent.get("get-task-allow") or prov.get("ProvisionedDevices"):
                out.append(_f("NM-MOB-045", f"{rel}!/{base}embedded.mobileprovision", None, repo,
                              ("get-task-allow true" if ent.get("get-task-allow") else "")
                              + (f" · {len(prov['ProvisionedDevices'])} provisioned device(s)" if prov.get("ProvisionedDevices") else "")))
        exe = pl.get("CFBundleExecutable")
        total = 0
        for n in names:
            if not n.startswith(base):
                continue
            info = z.getinfo(n)
            leaf = n[len(base):]
            if info.file_size > MAX_ENTRY or total > MAX_ARCHIVE or not (leaf == exe or TEXT_ENTRIES.search(n)
                                                                           or leaf.endswith((".jsbundle", ".plist", ".json", ".js"))):
                continue
            total += info.file_size
            data = z.read(n)
            texts[n] = data.decode("utf-8", "ignore") if leaf.endswith((".json", ".js", ".jsbundle")) else _strings(data)
            if leaf.endswith(".map"):
                out.append(_f("NM-MOB-044", f"{rel}!/{n}", None, repo, leaf))
    out += _secrets_in(texts, rel, repo) + _http_in(texts, rel, repo)
    return out


# --------------------------------------------------------------------------- entry points
def scan(root: str, repo: str) -> list[dict]:
    out, _ = scan_with_components(root, repo)
    return out


def scan_with_components(root: str, repo: str) -> tuple[list[dict], list[dict]]:
    out, comps = [], []
    for d, dirs, files in os.walk(root):
        dirs[:] = [x for x in dirs if x not in SKIP and not x.startswith(".")]
        for fn in files:
            p = os.path.join(d, fn)
            rel = os.path.relpath(p, root).replace(os.sep, "/")
            low = fn.lower()
            try:
                if low.endswith((".apk", ".aab")):
                    f, c = analyse_apk(p, rel, repo)
                    out += f
                    comps += c
                    continue
                if low.endswith(".ipa"):
                    out += analyse_ipa(p, rel, repo)
                    continue
                ext = os.path.splitext(low)[1]
                is_rules = low in ("database.rules.json", "firestore.rules", "storage.rules") or (low.endswith(".rules") and "firebase" in rel.lower())
                if not (is_rules or ext in (".java", ".kt", ".swift", ".m", ".mm", ".dart", ".js", ".jsx", ".ts", ".tsx")
                        or low in ("build.gradle", "build.gradle.kts")):
                    continue
                if os.path.getsize(p) > MAX_TEXT:
                    continue
                text = open(p, encoding="utf-8", errors="ignore").read()
            except OSError:
                continue
            if is_rules:
                out += backend_rules_findings(text, rel, repo)
            elif low.startswith("build.gradle"):
                if "com.android" in text or "android {" in text or "android{" in text:
                    out += gradle_findings(text, rel, repo)
            else:
                out += source_findings(text, rel, repo)
    return out, comps


def applicable(root: str) -> bool:
    for d, dirs, files in os.walk(root):
        dirs[:] = [x for x in dirs if x not in SKIP and not x.startswith(".")]
        for fn in files:
            if fn.lower().endswith((".apk", ".aab", ".ipa", ".swift", ".dart")) or fn in ("AndroidManifest.xml", "Info.plist",
                                                                                         "pubspec.yaml", "Podfile", "firestore.rules"):
                return True
    return False
