# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Mobile app security: source rules, Gradle, Firebase rules, compiled AndroidManifest decoding, APK and IPA analysis."""
import plistlib
import struct
import zipfile

from myelin_engine import mobile

NS = "http://schemas.android.com/apk/res/android"


def _axml(elements):
    """Minimal binary-XML encoder: elements is a list of (tag, [(attr, value)]) start tags, closed in reverse order.
    Values: True/False become booleans, ints become decimal ints, str become string references."""
    strings = []
    resid = {"debuggable": 0x0101000f, "usesCleartextTraffic": 0x010104ec, "allowBackup": 0x01010280, "exported": 0x01010010,
             "name": 0x01010003, "minSdkVersion": 0x0101020c}
    attrs = sorted({a for _, at in elements for a, _ in at}, key=lambda a: a not in resid)
    for a in attrs:
        if a not in strings:
            strings.append(a)
    strings += [NS, "android"]
    for tag, at in elements:
        for s in [tag] + [v for _, v in at if isinstance(v, str)]:
            if s not in strings:
                strings.append(s)

    def idx(s):
        return strings.index(s)

    # string pool (UTF-16)
    body, offs = b"", []
    for s in strings:
        offs.append(len(body))
        body += struct.pack("<H", len(s)) + s.encode("utf-16-le") + b"\0\0"
    while len(body) % 4:
        body += b"\0"
    hdr = 28
    pool = struct.pack("<HHIIIIII", 0x0001, hdr, hdr + 4 * len(strings) + len(body), len(strings), 0, 0,
                       hdr + 4 * len(strings), 0) + b"".join(struct.pack("<I", o) for o in offs) + body
    ids = [resid[a] for a in attrs if a in resid]
    resmap = struct.pack("<HHI", 0x0180, 8, 8 + 4 * len(ids)) + b"".join(struct.pack("<I", i) for i in ids)
    chunks = b""
    for tag, at in elements:
        ab = b""
        for a, v in at:
            if isinstance(v, bool):
                raw, vt, vd = 0xFFFFFFFF, 0x12, 0xFFFFFFFF if v else 0
            elif isinstance(v, int):
                raw, vt, vd = 0xFFFFFFFF, 0x10, v
            else:
                raw, vt, vd = idx(v), 0x03, idx(v)
            ab += struct.pack("<IIIHBBI", idx(NS), idx(a), raw, 8, 0, vt, vd)
        size = 16 + 20 + len(ab)
        chunks += struct.pack("<HHIII", 0x0102, 16, size, 1, 0xFFFFFFFF)
        chunks += struct.pack("<IIHHHHHH", 0xFFFFFFFF, idx(tag), 20, 20, len(at), 0, 0, 0) + ab
    for tag, _ in reversed(elements):
        chunks += struct.pack("<HHIIIII", 0x0103, 16, 24, 1, 0xFFFFFFFF, 0xFFFFFFFF, idx(tag))
    data = pool + resmap + chunks
    return struct.pack("<HHI", 0x0003, 8, 8 + len(data)) + data


MANIFEST = [("manifest", []), ("uses-sdk", [("minSdkVersion", 19)]),
            ("application", [("debuggable", True), ("usesCleartextTraffic", True), ("allowBackup", True)]),
            ("provider", [("name", "com.acme.Files"), ("exported", True)])]


def test_decode_axml_round_trip():
    xml = mobile.decode_axml(_axml(MANIFEST))
    assert 'android:debuggable="true"' in xml and 'android:minSdkVersion="19"' in xml
    assert '<provider android:name="com.acme.Files" android:exported="true">' in xml
    assert mobile.decode_axml(b"<manifest/>") is None


def test_apk_analysis(tmp_path):
    apk = tmp_path / "app-release.apk"
    key = "AKIA" + "Q7WXYZ2ABCDEFGH3"
    with zipfile.ZipFile(apk, "w") as z:
        z.writestr("AndroidManifest.xml", _axml(MANIFEST))
        z.writestr("classes.dex", b"dex\n035\0" + f"\0\0https://api.acme.io/v1\0http://tracker.acme-ads.com/p\0{key}\0".encode())
        z.writestr("META-INF/CERT.RSA", b"0\x82..CN=Android Debug, O=Android, C=US..")
        z.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\n")
        z.writestr("META-INF/com.squareup.okhttp3_okhttp.version", "3.12.0\n")
        z.writestr("assets/index.android.bundle.map", "{}")
    found, comps = mobile.analyse_apk(str(apk), "dist/app-release.apk", "r")
    ids = {f["rule_id"] for f in found}
    assert {"NM-CFG-001", "NM-CFG-002", "NM-CFG-004", "NM-MOB-016", "NM-MOB-040", "NM-MOB-041", "NM-MOB-042",
            "NM-MOB-043", "NM-MOB-044"} <= ids
    assert all(f["engine"] == "mobile" for f in found)
    sec = next(f for f in found if f["rule_id"] == "NM-MOB-042")
    assert key not in sec["evidence"] and sec["masvs"] == "MASVS-STORAGE"
    http = next(f for f in found if f["rule_id"] == "NM-MOB-043")
    assert http["plain_http_hosts"] == ["tracker.acme-ads.com"]
    assert comps == [{"ecosystem": "maven", "name": "com.squareup.okhttp3:okhttp", "version": "3.12.0",
                      "file": "dist/app-release.apk!/META-INF/com.squareup.okhttp3_okhttp.version", "detection": "binary",
                      "scope": "bundled"}]


def test_ipa_analysis(tmp_path):
    ipa = tmp_path / "Acme.ipa"
    info = plistlib.dumps({"CFBundleExecutable": "Acme", "NSAppTransportSecurity": {
        "NSExceptionDomains": {"legacy.acme.com": {"NSExceptionAllowsInsecureHTTPLoads": True}}}}, fmt=plistlib.FMT_BINARY)
    prov = b"\x30\x80junk" + plistlib.dumps({"Entitlements": {"get-task-allow": True}, "ProvisionedDevices": ["a", "b"]}) + b"sig"
    with zipfile.ZipFile(ipa, "w") as z:
        z.writestr("Payload/Acme.app/Info.plist", info)
        z.writestr("Payload/Acme.app/embedded.mobileprovision", prov)
        z.writestr("Payload/Acme.app/Acme", b"\xcf\xfa\xed\xfe....http://api.acme-legacy.com/login\0sk_live_" + b"4eC39HqLyjWDarjtT1zdp7dc\0")
    found = mobile.analyse_ipa(str(ipa), "Acme.ipa", "r")
    ids = {f["rule_id"] for f in found}
    assert {"NM-MOB-045", "NM-MOB-046", "NM-MOB-042", "NM-MOB-043"} <= ids
    assert "2 provisioned device" in next(f for f in found if f["rule_id"] == "NM-MOB-045")["evidence"]


def _scan(tmp_path, files):
    for rel, text in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    return {(f["rule_id"], f["file"]) for f in mobile.scan(str(tmp_path), "r")}


def test_source_rules(tmp_path):
    got = _scan(tmp_path, {
        "app/src/main/java/com/acme/Web.kt": "import android.webkit.WebView\nfun s(w: WebView){ w.addJavascriptInterface(Bridge(), \"b\")\n"
                                            " w.settings.allowUniversalAccessFromFileURLs = true }\n"
                                            "override fun onReceivedSslError(v: WebView, handler: SslErrorHandler, e: SslError) { handler.proceed() }\n"
                                            "val pi = PendingIntent.getActivity(ctx, 0, i, 0)\nLog.d(\"auth\", \"token=$accessToken\")\n"
                                            "prefs.edit().putString(\"auth_token\", t).apply()\nval k = SecretKeySpec(\"0123456789abcdef\".toByteArray(), \"AES\")\n",
        "app/src/main/java/com/acme/Safe.kt": "import android.app.PendingIntent\nval pi = PendingIntent.getActivity(ctx, 0, i, PendingIntent.FLAG_IMMUTABLE)\n",
        "ios/Acme/Store.swift": "UserDefaults.standard.set(token, forKey: \"accessToken\")\nlet q = [kSecAttrAccessible: kSecAttrAccessibleAlways]\n"
                                "let w = UIWebView()\nprint(\"password: \\(password)\")\n",
        "lib/net.dart": "client.badCertificateCallback = (cert, host, port) => true;\n",
        "src/Login.tsx": "import {WebView} from 'react-native-webview'\nimport AsyncStorage from '@react-native-async-storage/async-storage'\n"
                         "await AsyncStorage.setItem('refreshToken', t)\n<WebView originWhitelist={['*']} />\n",
        "server/util.java": "class U { void log(){ Log.d(\"x\", password); } }\n",
    })
    for rid in ("NM-MOB-001", "NM-MOB-002", "NM-MOB-003", "NM-MOB-005", "NM-MOB-006", "NM-MOB-008", "NM-MOB-009"):
        assert (rid, "app/src/main/java/com/acme/Web.kt") in got, rid
    assert not any(f == "app/src/main/java/com/acme/Safe.kt" for _, f in got)
    assert {("NM-MOB-005", "ios/Acme/Store.swift"), ("NM-MOB-020", "ios/Acme/Store.swift"),
            ("NM-MOB-022", "ios/Acme/Store.swift"), ("NM-MOB-006", "ios/Acme/Store.swift")} <= got
    assert ("NM-MOB-003", "lib/net.dart") in got
    assert {("NM-MOB-005", "src/Login.tsx"), ("NM-MOB-031", "src/Login.tsx")} <= got
    assert not any(f == "server/util.java" for _, f in got)        # not an Android file


def test_gradle_and_firebase(tmp_path):
    got = _scan(tmp_path, {
        "app/build.gradle": "android {\n defaultConfig { minSdkVersion 21 }\n signingConfigs { release { storePassword \"hunter22\" } }\n"
                            " buildTypes {\n  release {\n   minifyEnabled false\n   debuggable true\n  }\n }\n}\n",
        "database.rules.json": '{"rules": {".read": true, ".write": "auth != null"}}',
        "firestore.rules": "service cloud.firestore { match /databases/{db}/documents { match /{d=**} { allow read, write: if true; } } }",
    })
    assert {("NM-MOB-013", "app/build.gradle"), ("NM-MOB-014", "app/build.gradle"), ("NM-MOB-015", "app/build.gradle"),
            ("NM-MOB-016", "app/build.gradle"), ("NM-MOB-030", "database.rules.json"), ("NM-MOB-030", "firestore.rules")} <= got
    assert mobile.applicable(str(tmp_path))
