# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Privacy and personal-data (PII) analysis. Rules NM-PII-0xx. Original work: not derived from any third-party rule registry.

  Inventory   where personal data is defined: ORM models, entity classes, SQL DDL, Protobuf, Prisma, GraphQL, JSON Schema
              and OpenAPI, grouped by category (contact, government ID, financial, health, biometric, location, special
              category) to support a record of processing (GDPR Art. 30) and a data map.
  Flows       personal data written to logs, put in URLs / query strings, sent to analytics or error-tracking SDKs, or placed
              in prompts for hosted AI models.
  Storage     high-risk identifiers kept in plain columns (no encryption, hashing or tokenisation hint); card security
              codes stored at all.
  Data        real-looking personal data committed to the repository: card numbers that pass the Luhn check, Aadhaar numbers
              that pass the Verhoeff check, valid PAN and SSN formats, IBANs that pass mod-97, and data dumps full of email
              addresses. Published test numbers are ignored. Values are always redacted in findings.

Each finding carries the obligations it bears on: GDPR (Art. 5, 9, 25, 32), the Indian DPDP Act 2023, PCI DSS v4.0 and HIPAA.
"""
from __future__ import annotations

import os
import re

SKIP = {".git", "node_modules", "vendor", ".venv", "venv", "dist", "build", "target", "__pycache__", "site-packages", ".tox",
        "Pods", ".gradle", "coverage", ".next"}
MAX = 1_000_000
CODE_EXT = {".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".java", ".kt", ".scala", ".go", ".cs", ".rb", ".php", ".swift",
            ".dart", ".rs"}
SCHEMA_EXT = {".sql", ".proto", ".prisma", ".graphql", ".gql"}
DATA_EXT = {".csv", ".tsv", ".json", ".jsonl", ".ndjson", ".sql", ".yaml", ".yml", ".xml", ".txt", ".xlsx"}
TEST_PATH = re.compile(r"(^|/)(tests?|spec|__tests__|fixtures?|testdata|mocks?|seeds?|samples?|examples?)(/|$)|[._-](test|spec)\.", re.I)

# category: (field-name pattern, label, sensitivity)
CATEGORIES = {
    "government_id": (r"ssn|social_?security(?:_?(?:no|number))?|aadhaa?r(?:_?(?:no|num|number|id))?|uidai|pan_?(?:no|num|number|card)|national_?id|nin_?(?:no|number)?|"
                      r"tax_?id|tin_?(?:no|number)|voter_?id|driving_?licen[cs]e|dl_?(?:no|number)|passport(?:_?(?:no|number))?",
                      "government identifier", "high"),
    "financial": (r"card_?(?:no|num|number)|cc_?(?:no|num|number)|credit_?card(?:_?number)?|debit_?card(?:_?number)?|pan_?card_?number|(?:card_?)?cvv2?|(?:card_?)?cvc2?|"
                  r"card_?security_?code|iban|account_?(?:no|num|number)|bank_?account|routing_?number|ifsc|upi_?(?:id|vpa)|"
                  r"salary|income", "financial", "high"),
    "health": (r"diagnos[ie]s|medical(?:_\w+)?|health_?\w*|blood_?(?:group|type)|prescription|medication|icd_?10|allerg(?:y|ies)|"
               r"disabilit(?:y|ies)|patient_?\w*|insurance_?(?:no|number|id)|mrn", "health", "high"),
    "biometric": (r"fingerprint_?(?:template|image|data|scan|minutiae)|face_?(?:template|embedding|encoding|id)|biometric\w*|iris_?\w*|voice_?print|retina",
                  "biometric", "high"),
    "special": (r"religion|caste|ethnicity|race|sexual_?orientation|gender_?identity|political_?\w*|trade_?union",
                "special-category (GDPR Art. 9)", "high"),
    "contact": (r"e_?mail(?:_?address)?|phone(?:_?(?:no|num|number))?|mobile(?:_?(?:no|num|number))?|msisdn|telephone|"
                r"contact_?(?:no|number)|whats_?app", "contact", "medium"),
    "dob": (r"dob|date_?of_?birth|birth_?date|birthdate|birth_?day", "date of birth", "medium"),
    "location": (r"home_?address|street_?address|address_?line_?\d?|residential_?address|postcode|post_?code|zip_?code|pin_?code|"
                 r"latitude|longitude|geo_?location|gps_?\w*|ip_?address|device_?id|imei|advertising_?id|idfa|gaid",
                 "location / device identifier", "medium"),
    "identity": (r"first_?name|last_?name|full_?name|surname|maiden_?name|father_?name|mother_?name|gender|nationality",
                 "identity", "low"),
}
CAT_RX = {k: re.compile(rf"^(?:{v[0]})$", re.I) for k, v in CATEGORIES.items()}
HIGH_RISK = {"government_id", "financial", "health", "biometric", "special"}
PROTECTED = re.compile(r"(?i)encrypt|cipher|hash|digest|token|masked|mask_|redact|last_?4|last_?four|_enc\b|^enc_|_hmac|pgp_sym|"
                       r"EncryptedType|StringEncryptedType|@Convert|@Encrypted|encrypted_|vault|kms|fernet|bcrypt|argon")
LOGGING = re.compile(r"\b(?:log(?:ger|ging)?|LOG|LOGGER|console|print(?:ln|f)?|logrus|zap|slog|Log|NSLog|syslog|"
                     r"error_log|var_dump|fmt)\s*[.(]\s*(?:(?:debug|info|warn(?:ing)?|error|critical|fatal|trace|log|d|i|w|e|v|"
                     r"Debug|Info|Warn|Error|Printf|Println|Print|Infof|Errorf|Debugf|Warnf|LogInformation|LogWarning|LogError|"
                     r"LogDebug)\s*\()?")
ANALYTICS = re.compile(r"\b(?:analytics|mixpanel|amplitude|segment|posthog|gtag|ga|fbq|heap|hotjar|clevertap|moengage|braze|"
                       r"appsFlyer|appsflyer|branch|firebase\.analytics|FirebaseAnalytics|logEvent|Sentry|sentry_sdk|datadogRum|"
                       r"newrelic|FullStory|FS|LogRocket|intercom|Intercom)\s*\.?\s*(?:track|identify|people\.set|capture|"
                       r"setUserProperties|setUser|set_user|setUserId|logEvent|addAction|setCustomAttribute|identifyUser|alias|"
                       r"register|people|event|send|config|init|setContext|set_context|configure_scope|log_event)?\s*\(", re.I)
AI_CALL = re.compile(r"(?:chat\.completions\.create|completions\.create|messages\.create|ChatCompletion\.create|generate_content|"
                     r"generateContent|\.invoke\(|\.ainvoke\(|\.predict\(|llm\(|ChatOpenAI|ChatAnthropic|Bedrock\w*\.invoke_model|"
                     r"invoke_model|responses\.create|ollama\.(?:chat|generate)|openai\.|anthropic\.)")
QUERY_PII = re.compile(r"[?&](email|e-?mail|phone|mobile|ssn|aadhaa?r|pan|dob|date_?of_?birth|card(?:_?number)?|cvv|passport|"
                       r"account_?number|iban|password|national_?id)=", re.I)

OBLIG = {
    "log": ["GDPR Art. 5(1)(c) data minimisation", "GDPR Art. 32 security of processing", "DPDP Act 2023 s.8(5) safeguards"],
    "url": ["GDPR Art. 32 security of processing", "DPDP Act 2023 s.8(5) safeguards", "PCI DSS v4.0 Req. 4.2"],
    "third": ["GDPR Art. 28 processors", "GDPR Art. 44 international transfers", "DPDP Act 2023 s.8(2) data processors",
              "DPDP Act 2023 s.16 transfers"],
    "ai": ["GDPR Art. 5(1)(b) purpose limitation", "GDPR Art. 28 processors", "DPDP Act 2023 s.8(2) data processors"],
    "store": ["GDPR Art. 25 data protection by design", "GDPR Art. 32 security of processing", "DPDP Act 2023 s.8(5) safeguards"],
    "card": ["PCI DSS v4.0 Req. 3.3.1 (no SAD after authorisation)", "PCI DSS v4.0 Req. 3.5.1 (render PAN unreadable)"],
    "data": ["GDPR Art. 5(1)(f) integrity and confidentiality", "GDPR Art. 32 security of processing",
             "DPDP Act 2023 s.8(5) safeguards"],
    "inv": ["GDPR Art. 30 records of processing", "GDPR Art. 35 DPIA (special categories)", "DPDP Act 2023 s.8 obligations"],
}

RULES = {
    "NM-PII-001": ("Personal data inventory", "info", "CWE-359", "inv",
                   "Review the inventory with your privacy team: confirm each field has a lawful basis and a retention period, "
                   "and record it in your record of processing (GDPR Art. 30)."),
    "NM-PII-002": ("Special-category or high-risk personal data processed", "low", "CWE-359", "inv",
                   "Confirm the legal basis (GDPR Art. 9 / DPDP consent), run a DPIA, restrict access, and encrypt these fields."),
    "NM-PII-010": ("Personal data written to logs", "medium", "CWE-532", "log",
                   "Log a pseudonymous ID instead of the value, or mask it (e.g. j***@example.com); add a log redaction filter."),
    "NM-PII-011": ("Personal data placed in a URL or query string", "medium", "CWE-598", "url",
                   "Send personal data in the request body over HTTPS (POST); URLs end up in proxy, server and browser logs."),
    "NM-PII-012": ("Personal data sent to an analytics or monitoring service", "medium", "CWE-359", "third",
                   "Send a pseudonymous user ID only; disable automatic PII capture (sendDefaultPii=false, mask inputs in "
                   "session replay) and cover the vendor in a data processing agreement."),
    "NM-PII-013": ("Personal data included in a prompt to a hosted AI model", "medium", "CWE-359", "ai",
                   "Remove or pseudonymise personal data before building the prompt, use a provider with zero data retention "
                   "and a DPA, and tell users in your privacy notice."),
    "NM-PII-020": ("High-risk identifier stored without encryption", "medium", "CWE-311", "store",
                   "Encrypt the column (application-level or database TDE plus column encryption), or store a token / hash "
                   "and keep the raw value in a vault."),
    "NM-PII-021": ("Card security code (CVV) stored", "high", "CWE-312", "card",
                   "Never store CVV/CVC after authorisation; remove the field and purge existing values."),
    "NM-PII-030": ("Real-looking payment card number committed", "high", "CWE-359", "data",
                   "Remove the file from the repository and its history; use published test card numbers in fixtures."),
    "NM-PII-031": ("Real-looking Aadhaar number committed", "high", "CWE-359", "data",
                   "Remove the value and its history; Aadhaar numbers may only be stored as permitted by UIDAI (masked or in an "
                   "Aadhaar Data Vault)."),
    "NM-PII-032": ("Real-looking PAN (Indian tax ID) committed", "medium", "CWE-359", "data",
                   "Remove the value from the repository and its history; generate synthetic test data instead."),
    "NM-PII-033": ("Real-looking US Social Security number committed", "high", "CWE-359", "data",
                   "Remove the value from the repository and its history; generate synthetic test data instead."),
    "NM-PII-034": ("Real-looking IBAN committed", "medium", "CWE-359", "data",
                   "Remove the value from the repository and its history; use the published example IBANs in fixtures."),
    "NM-PII-035": ("Data export with many email addresses committed", "high", "CWE-359", "data",
                   "Remove the export from the repository and its history; keep production data out of source control."),
}

TEST_CARDS = {"4111111111111111", "4242424242424242", "4012888888881881", "4000056655665556", "5555555555554444",
              "5105105105105100", "5200828282828210", "378282246310005", "371449635398431", "6011111111111117",
              "6011000990139424", "3530111333300000", "30569309025904", "4000000000000002", "4000000000009995",
              "2223003122003222", "6200000000000005", "4000000000000077", "4000000000003220", "5454545454545454",
              "4444333322221111", "5425233430109903", "4917610000000000", "4988080000000000", "36227206271667"}
TEST_IBANS = {"GB82WEST12345698765432", "DE89370400440532013000", "FR1420041010050500013M02606", "NL91ABNA0417164300",
              "GB29NWBK60161331926819", "ES9121000418450200051332", "IT60X0542811101000000123456", "BE68539007547034"}
TEST_SSN = {"078-05-1120", "123-45-6789", "219-09-9999", "457-55-5462"}
DEMO_DOMAINS = re.compile(r"@(?:example\.(?:com|org|net)|test\.com|localhost|acme\.(?:com|test)|email\.com|domain\.com|"
                          r"mailinator\.com|foo\.com|bar\.com|company\.com|yourcompany\.com|sample\.com)$", re.I)


def _f(rid, rel, line, repo, ev, **kw):
    title, sev, cwe, ob, fix = RULES[rid]
    return {"engine": "privacy", "rule_id": rid, "title": kw.pop("title", title), "severity": kw.pop("severity", sev),
            "cwe": cwe, "repo": repo, "file": rel, "line": line, "evidence": str(ev)[:220], "remediation": fix,
            "category": "privacy", "obligations": OBLIG[ob], **kw}


def snake(name: str) -> str:
    return re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", name).lower().strip("_")


def classify(name: str) -> str | None:
    n = snake(name)
    n = re.sub(r"^(?:user|customer|client|member|patient|employee|account|owner|billing|shipping|primary|secondary|"
               r"contact|holder|applicant|beneficiary)_", "", n) or n
    for cat, rx in CAT_RX.items():
        if rx.match(n):
            return cat
    return None


# --------------------------------------------------------------------------- checksums
def luhn(d: str) -> bool:
    s, alt = 0, False
    for c in reversed(d):
        x = int(c)
        if alt:
            x = x * 2 - 9 if x > 4 else x * 2
        s += x
        alt = not alt
    return s % 10 == 0


_VD = [[0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 2, 3, 4, 0, 6, 7, 8, 9, 5], [2, 3, 4, 0, 1, 7, 8, 9, 5, 6], [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
       [4, 0, 1, 2, 3, 9, 5, 6, 7, 8], [5, 9, 8, 7, 6, 0, 4, 3, 2, 1], [6, 5, 9, 8, 7, 1, 0, 4, 3, 2], [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
       [8, 7, 6, 5, 9, 3, 2, 1, 0, 4], [9, 8, 7, 6, 5, 4, 3, 2, 1, 0]]
_VP = [[0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 5, 7, 6, 2, 8, 3, 0, 9, 4], [5, 8, 0, 3, 7, 9, 6, 1, 4, 2], [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
       [9, 4, 5, 3, 1, 2, 6, 8, 7, 0], [4, 2, 8, 6, 5, 7, 3, 9, 0, 1], [2, 7, 9, 3, 8, 0, 6, 4, 1, 5], [7, 0, 4, 6, 9, 1, 3, 2, 5, 8]]


def verhoeff(d: str) -> bool:
    c = 0
    for i, ch in enumerate(reversed(d)):
        c = _VD[c][_VP[i % 8][int(ch)]]
    return c == 0


def iban_ok(s: str) -> bool:
    s = s.replace(" ", "").upper()
    if not re.fullmatch(r"[A-Z]{2}\d{2}[A-Z0-9]{11,30}", s):
        return False
    r = s[4:] + s[:4]
    return int("".join(str(int(c, 36)) for c in r)) % 97 == 1


def redact(v: str) -> str:
    v = re.sub(r"\s", "", v)
    return v[:2] + "•" * max(0, len(v) - 6) + v[-4:] if len(v) > 6 else "••••"


CARD = re.compile(r"(?<![\w.-])(?:\d[ -]?){12,18}\d(?![\w.-])")
AADHAAR = re.compile(r"(?<![\w-])[2-9]\d{3}[ -]?\d{4}[ -]?\d{4}(?![\d-])")
PAN = re.compile(r"\b[A-Z]{3}[PCHFATBLJG][A-Z]\d{4}[A-Z]\b")
SSN = re.compile(r"(?<![\d-])(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}(?![\d-])")
IBAN = re.compile(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?\b")
EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
CARD_PREFIX = re.compile(r"^(?:4|5[1-5]|2[2-7]|3[47]|6(?:011|5|4[4-9])|35|30[0-5]|36|38|62)")
CTX_AADHAAR = re.compile(r"(?i)aadhaa?r|uid|uidai")
CTX_SSN = re.compile(r"(?i)ssn|social|security")


def data_findings(text: str, rel: str, repo: str) -> list[dict]:
    out, seen = [], set()
    is_test = bool(TEST_PATH.search(rel))

    first = {}

    def add(rid, val, ln, **kw):
        if (rid, val) in seen:
            return
        seen.add((rid, val))
        if rid in first:                                   # one finding per rule and file, every line listed
            f = first[rid]
            f["count"] += 1
            if len(f["lines"]) < 50:
                f["lines"].append(ln)
            f["evidence"] = f"{f['count']} values, e.g. {f['_first']}"
            return
        sev = RULES[rid][1]
        if is_test and sev == "high":
            sev = "medium"
        f = _f(rid, rel, ln, repo, redact(val), severity=sev, **({"context": "test data"} if is_test else {}), **kw)
        f.update(count=1, lines=[ln], _first=redact(val))
        first[rid] = f
        out.append(f)

    for ln, line in enumerate(text.splitlines(), 1):
        if len(line) > 4000:
            line = line[:4000]
        for m in CARD.finditer(line):
            d = re.sub(r"\D", "", m.group(0))
            if 13 <= len(d) <= 19 and d not in TEST_CARDS and CARD_PREFIX.match(d) and luhn(d) and len(set(d)) > 3 \
                    and not re.search(r"(?i)(?:id|uuid|timestamp|ts|epoch|order|invoice|phone|tel)\W{0,3}$", line[:m.start()]):
                add("NM-PII-030", d, ln)
        for m in AADHAAR.finditer(line):
            d = re.sub(r"\D", "", m.group(0))
            if len(d) == 12 and verhoeff(d) and len(set(d)) > 3 and (CTX_AADHAAR.search(line) or " " in m.group(0) or "-" in m.group(0)):
                add("NM-PII-031", d, ln)
        for m in PAN.finditer(line):
            if m.group(0) not in ("ABCPE1234F", "AAAPA1234A", "ABCDE1234F", "AAAAA0000A"):
                add("NM-PII-032", m.group(0), ln)
        for m in SSN.finditer(line):
            if m.group(0) not in TEST_SSN and CTX_SSN.search(line):
                add("NM-PII-033", m.group(0), ln)
        for m in IBAN.finditer(line):
            v = m.group(0).replace(" ", "")
            if v not in TEST_IBANS and iban_ok(v):
                add("NM-PII-034", v, ln)
    ext = os.path.splitext(rel)[1].lower()
    if ext in (".csv", ".tsv", ".sql", ".jsonl", ".ndjson", ".json", ".xml"):
        emails = {e.lower() for e in EMAIL.findall(text) if not DEMO_DOMAINS.search(e) and not e.lower().endswith((".png", ".jpg"))}
        if len(emails) >= 25:
            out.append(_f("NM-PII-035", rel, None, repo, f"{len(emails)} distinct addresses, e.g. {redact(sorted(emails)[0])}",
                          severity="medium" if is_test else "high", count=len(emails)))
    for f in out:
        f.pop("_first", None)
    return out


# --------------------------------------------------------------------------- field declarations
DECL = [
    re.compile(r"^\s*(\w+)\s*[:=]\s*(?:models\.\w+|Column|mapped_column|db\.Column|Field|fields\.\w+|sa\.Column|"
               r"Mapped\[|Optional\[|str\b|int\b|date\b|datetime\b|EmailStr|constr|SecretStr|Encrypted)"),       # Python
    re.compile(r"^\s*(?:@\w+(?:\([^)]*\))?\s*)*(?:private|public|protected|internal)?\s*(?:final\s+|readonly\s+|lateinit\s+)?"
               r"(?:val|var|String|Integer|Long|int|long|LocalDate|Date|BigDecimal|byte\[\]|char\[\]|string|DateTime|Guid|decimal)"
               r"\??\s+(\w+)\s*(?:[;:={]|$)"),                                                                    # Java/Kotlin/C#
    re.compile(r"^\s*(?:readonly\s+)?(\w+)\??\s*:\s*(?:string|number|Date|bigint|String|Number|z\.\w+)"),      # TypeScript
    re.compile(r"^\s*([A-Z]\w*)\s+\*?(?:string|int\d*|time\.Time|\[\]byte|sql\.\w+)\b.*`"),                      # Go struct
    re.compile(r"^\s*[\"`\[]?(\w+)[\"`\]]?\s+(?:varchar|nvarchar|char|text|citext|int|integer|bigint|smallint|numeric|"
               r"decimal|date|timestamp\w*|uuid|bytea|blob|clob|json|jsonb|string|varbinary|binary)\b", re.I),     # SQL DDL
    re.compile(r"^\s*(?:repeated\s+|optional\s+)?(?:string|int32|int64|bytes|google\.type\.\w+|\w+)\s+(\w+)\s*=\s*\d+\s*;"),  # proto
    re.compile(r"^\s*(\w+)\s+(?:String|Int|BigInt|DateTime|Json|Bytes|Decimal)\??\b"),                          # Prisma
    re.compile(r"^\s*(\w+)\s*(?:\([^)]*\))?\s*:\s*\[?(?:String|Int|Date|DateTime|Email|ID)!?\]?!?\s*$"),          # GraphQL
    re.compile(r"^\s*\"(\w+)\"\s*:\s*\{\s*(?:\"type\"|\"format\"|\"\$ref\")"),                                  # JSON Schema / OpenAPI json
    re.compile(r"^\s{2,}(\w+):\s*$"),                                                                             # OpenAPI yaml (next line: type)
]
MODEL_PATH = re.compile(r"(?i)(^|/)(models?|entit(?:y|ies)|schemas?|dto|domain|migrations?|db|database|prisma|proto|graphql|"
                        r"api|openapi|swagger)(/|\.|$)|models?\.py$|schema\.\w+$|\.entity\.\w+$|openapi|swagger")


def declarations(text: str, rel: str):
    ext = os.path.splitext(rel)[1].lower()
    lines = text.splitlines()
    yaml_api = ext in (".yaml", ".yml") and re.search(r"(?m)^(?:openapi|swagger)\s*:", text)
    json_api = ext == ".json" and ("\"properties\"" in text and ("\"openapi\"" in text or "\"$schema\"" in text or "\"swagger\"" in text))
    if ext in (".yaml", ".yml") and not yaml_api or ext == ".json" and not json_api:
        return
    for i, line in enumerate(lines, 1):
        for n, rx in enumerate(DECL):
            if n == 9:
                if not yaml_api or i >= len(lines) or not re.match(r"^\s+(?:type|format|\$ref)\s*:", lines[i]):
                    continue
            elif n == 8 and not json_api:
                continue
            m = rx.match(line)
            if m:
                yield i, m.group(1), line
                break


def inventory(root: str) -> dict[str, list[dict]]:
    from . import vendored
    inv: dict[str, list[dict]] = {}
    for d, dirs, files in os.walk(root):
        dirs[:] = [x for x in dirs if x not in SKIP and not x.startswith(".") and x not in vendored.GENERATED_DIRS]
        for fn in files:
            p = os.path.join(d, fn)
            rel = os.path.relpath(p, root).replace(os.sep, "/")
            ext = os.path.splitext(fn)[1].lower()
            if TEST_PATH.search(rel) or not (ext in SCHEMA_EXT or (ext in CODE_EXT and MODEL_PATH.search(rel))
                                              or ext in (".yaml", ".yml", ".json")):
                continue
            try:
                if os.path.getsize(p) > MAX:
                    continue
                text = open(p, encoding="utf-8", errors="ignore").read()
            except OSError:
                continue
            for ln, name, line in declarations(text, rel):
                cat = classify(name)
                if cat:
                    inv.setdefault(cat, []).append({"field": name, "file": rel, "line": ln, "protected": bool(PROTECTED.search(line)
                                                                                                             or PROTECTED.search(name)),
                                                    "_src": line.strip()[:160]})
    return inv


def storage_findings(inv: dict, repo: str) -> list[dict]:
    out = []
    for cat in ("government_id", "financial", "health", "biometric"):
        for e in inv.get(cat, []):
            n = snake(e["field"])
            if re.search(r"cvv|cvc|card_?security_?code", n):
                out.append(_f("NM-PII-021", e["file"], e["line"], repo, e["_src"], field=e["field"]))
            elif not e["protected"] and not re.search(r"salary|income|medical\w*|health\w*|patient\w*|allerg|disabilit", n) \
                    and not e["file"].endswith((".graphql", ".gql", ".json", ".yaml", ".yml", ".proto")):
                out.append(_f("NM-PII-020", e["file"], e["line"], repo, e["_src"], field=e["field"],
                              title=f"{CATEGORIES[cat][1].capitalize()} '{e['field']}' stored without encryption"))
    return out


# --------------------------------------------------------------------------- data flows in code
PII_WORD = re.compile(r"(?<![A-Za-z0-9])(?:[A-Za-z]+_)?(?:e_?mail(?:_?address)?|phone(?:_?(?:no|number))?|mobile_?(?:no|number)|msisdn|"
                      r"ssn|aadhaa?r(?:_?(?:no|number))?|pan_?(?:no|number|card)|passport(?:_?(?:no|number))?|dob|date_?of_?birth|"
                      r"birth_?date|card_?(?:no|number)|cc_?number|cvv|iban|account_?number|national_?id|"
                      r"(?:home|street)_?address|first_?name|last_?name|full_?name|diagnosis|medical_?record|"
                      r"emailAddress|phoneNumber|mobileNumber|dateOfBirth|cardNumber|accountNumber|nationalId|passportNumber|"
                      r"firstName|lastName|fullName|homeAddress|aadhaarNumber|panNumber)(?![A-Za-z0-9])", re.I)
LITERAL = re.compile(r"([\"'])(?:(?!\1).)*\1")


def _pii_in(code: str) -> str | None:
    """A PII identifier used as a value (variables, attributes, interpolations), ignoring plain words inside string literals
    unless interpolated."""
    interp = re.findall(r"\$\{([^}]+)\}|\{([^{}:!]+)[^{}]*\}|#\{([^}]+)\}|\$(\w+)", code)
    bare = LITERAL.sub(" ", code)
    for chunk in [bare] + ["".join(t) for t in interp]:
        m = PII_WORD.search(chunk)
        if m and not re.search(r"(?i)(?:mask|redact|hash|anonym|pseudonym|obfuscat|len|count|is_?valid|valid|exists|has_|_id\b|"
                               r"type|format|regex|field|label|placeholder)", chunk[max(0, m.start() - 12):m.end() + 12]):
            return m.group(0)
    return None


def flow_findings(text: str, rel: str, repo: str) -> list[dict]:
    out, hit = [], set()
    if TEST_PATH.search(rel):
        return out
    lines = text.splitlines()
    ai_file = bool(re.search(r"(?:import|from|require\()\s*['\"]?(?:openai|anthropic|@anthropic-ai|langchain|@langchain|"
                             r"google\.generativeai|@google/generative-ai|vertexai|boto3|ollama|litellm|llama_index)", text))
    for i, line in enumerate(lines, 1):
        s = line.strip()
        if not s or s.startswith(("#", "//", "*", "/*", "--")):
            continue
        stmt = " ".join(x.strip() for x in lines[i - 1:i + 2]) if s.endswith(("(", ",")) else s
        if "NM-PII-010" not in hit and LOGGING.search(s) and not re.search(r"(?i)\bimport\b|getLogger|logging\.basicConfig", s):
            w = _pii_in(stmt[LOGGING.search(stmt).end() - 1:] if LOGGING.search(stmt) else stmt)
            if w:
                hit.add("NM-PII-010")
                out.append(_f("NM-PII-010", rel, i, repo, s, field=w))
        m = QUERY_PII.search(line)
        if "NM-PII-011" not in hit and m and re.search(r"https?://|[\"'`/]\w*[?&]|fetch|axios|requests\.|http\.|url|href|"
                                                         r"redirect|router", line, re.I) and m.group(1).lower() != "password":
            hit.add("NM-PII-011")
            out.append(_f("NM-PII-011", rel, i, repo, s, field=m.group(1)))
        elif "NM-PII-011" not in hit and m and m.group(1).lower() == "password":
            hit.add("NM-PII-011")
            out.append(_f("NM-PII-011", rel, i, repo, s, field="password", severity="high",
                          title="Password placed in a URL or query string"))
        if "NM-PII-012" not in hit and ANALYTICS.search(s):
            w = _pii_in(stmt[ANALYTICS.search(stmt).end() - 1:]) if ANALYTICS.search(stmt) else None
            if w:
                hit.add("NM-PII-012")
                out.append(_f("NM-PII-012", rel, i, repo, s, field=w))
        if "NM-PII-012" not in hit and re.search(r"send_?[Dd]efault_?[Pp]ii\s*[:=]\s*(?:True|true)", s):
            hit.add("NM-PII-012")
            out.append(_f("NM-PII-012", rel, i, repo, s, field="sendDefaultPii",
                          title="Error tracking configured to send personal data automatically"))
        if ai_file and "NM-PII-013" not in hit and (AI_CALL.search(s) or re.search(r"(?i)\b(?:prompt|system_?prompt|messages?|"
                                                                                     r"content)\s*[:=]\s*(?:f?[\"'`]|\[|\{)", s)):
            window = " ".join(x.strip() for x in lines[i - 1:i + 6])
            w = _pii_in(window)
            if w:
                hit.add("NM-PII-013")
                out.append(_f("NM-PII-013", rel, i, repo, s, field=w))
    return out


# --------------------------------------------------------------------------- entry points
def scan(root: str, repo: str) -> list[dict]:
    from . import vendored
    out = []
    third_party = vendored.paths(root)
    for d, dirs, files in os.walk(root):
        dirs[:] = [x for x in dirs if x not in SKIP and not x.startswith(".") and x not in vendored.GENERATED_DIRS]
        for fn in files:
            p = os.path.join(d, fn)
            rel = os.path.relpath(p, root).replace(os.sep, "/")
            ext = os.path.splitext(fn)[1].lower()
            if ext not in CODE_EXT and ext not in DATA_EXT and ext not in SCHEMA_EXT or ext == ".xlsx":
                continue
            if rel in third_party:
                continue
            if re.search(r"(?i)(^|/)(package-lock|yarn\.lock|pnpm-lock|composer\.lock|poetry\.lock|Pipfile\.lock|go\.sum)|"
                         r"\.min\.js$|(^|/)locales?/|(^|/)i18n/", rel):
                continue
            try:
                if os.path.getsize(p) > MAX:
                    continue
                text = open(p, encoding="utf-8", errors="ignore").read()
            except OSError:
                continue
            if ext in CODE_EXT:
                out += flow_findings(text, rel, repo)
            out += data_findings(text, rel, repo)
    inv = inventory(root)
    out += storage_findings(inv, repo)
    if inv:
        summary = {cat: sorted({e["field"] for e in v}) for cat, v in inv.items()}
        files = sorted({e["file"] for v in inv.values() for e in v})
        n = sum(len(v) for v in summary.values())
        out.append(_f("NM-PII-001", files[0], None, repo,
                      "; ".join(f"{CATEGORIES[c][1]}: {', '.join(v[:6])}{'…' if len(v) > 6 else ''}" for c, v in summary.items()),
                      title=f"Personal data inventory: {n} field(s) in {len(summary)} categor{'y' if len(summary) == 1 else 'ies'}",
                      inventory={c: [{k: e[k] for k in ("field", "file", "line", "protected")} for e in v] for c, v in inv.items()},
                      files=files[:100]))
        risky = [c for c in summary if c in HIGH_RISK]
        if risky:
            out.append(_f("NM-PII-002", files[0], None, repo, ", ".join(f"{CATEGORIES[c][1]} ({len(summary[c])})" for c in risky),
                          title="High-risk personal data processed: " + ", ".join(CATEGORIES[c][1] for c in risky),
                          severity="medium" if {"health", "biometric", "special"} & set(risky) else "low"))
    return out


def applicable(root: str) -> bool:
    for d, dirs, files in os.walk(root):
        dirs[:] = [x for x in dirs if x not in SKIP and not x.startswith(".")]
        if any(os.path.splitext(f)[1].lower() in CODE_EXT | SCHEMA_EXT | {".csv", ".json", ".sql"} for f in files):
            return True
    return False
