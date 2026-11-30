# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Privacy / PII engine: inventory, flows to logs, URLs, analytics and AI prompts, storage and committed personal data."""
from myelin_engine import privacy as P


def _luhn_complete(prefix):
    for c in "0123456789":
        if P.luhn(prefix + c):
            return prefix + c


def _verhoeff_complete(prefix):
    for c in "0123456789":
        if P.verhoeff(prefix + c):
            return prefix + c


def _iban(country, bban):
    r = bban + country + "00"
    chk = 98 - int("".join(str(int(c, 36)) for c in r)) % 97
    return f"{country}{chk:02d}{bban}"


def test_checksums():
    assert P.luhn("4242424242424242") and not P.luhn("4242424242424241")
    assert P.verhoeff(_verhoeff_complete("49183726501"))
    assert P.iban_ok("GB82WEST12345698765432") and not P.iban_ok("GB82WEST12345698765431")
    assert P.classify("customerEmail") == "contact" and P.classify("aadhaar_number") == "government_id"
    assert P.classify("patient_diagnosis") == "health" and P.classify("order_total") is None


def _write(tmp_path, files):
    for rel, text in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)


def test_committed_personal_data(tmp_path):
    card = _luhn_complete("453201511283036")
    aad = _verhoeff_complete("49183726501")
    iban = _iban("DE", "370400440532013999")
    emails = "\n".join(f"{i},user{i}@gmail.com,Name {i}" for i in range(30))
    _write(tmp_path, {
        "exports/customers.csv": "id,email,name\n" + emails,
        "seed/notes.txt": f"card {card}\naadhaar: {aad[:4]} {aad[4:8]} {aad[8:]}\nPAN ABKPK1234Q\nssn: 512-44-2981\n{iban}\n",
        "docs/stripe.md": "test card 4242 4242 4242 4242 and 4111111111111111, ssn 123-45-6789, GB82WEST12345698765432",
    })
    f = P.scan(str(tmp_path), "r")
    got = {(x["rule_id"], x["file"]) for x in f}
    assert ("NM-PII-035", "exports/customers.csv") in got
    for rid in ("NM-PII-030", "NM-PII-031", "NM-PII-032", "NM-PII-033", "NM-PII-034"):
        assert (rid, "seed/notes.txt") in got, rid
    assert not any(file == "docs/stripe.md" for _, file in got)
    seed = [x for x in f if x["file"] == "seed/notes.txt"]
    assert all(x["severity"] != "high" and x["context"] == "test data" for x in seed)   # seed/ is test data
    assert all(card not in x["evidence"] and aad not in x["evidence"] for x in f)


def test_flows(tmp_path):
    _write(tmp_path, {
        "app/service.py": "import logging\nfrom openai import OpenAI\nlog = logging.getLogger(__name__)\n"
                          "def signup(user):\n    log.info(f\"new signup {user.email} {user.phone}\")\n"
                          "    log.info('signup ok id=%s', user.id)\n"
                          "    requests.get(f\"https://crm.acme.io/lookup?email={user.email}\")\n"
                          "    analytics.identify(user.id, {'email': user.email})\n"
                          "    client.chat.completions.create(model='m', messages=[{'role': 'user',\n"
                          "        'content': f\"Summarise the account of {user.full_name}, born {user.date_of_birth}\"}])\n",
        "web/app.ts": "Sentry.init({ dsn, sendDefaultPii: true })\nconsole.log('total', order.total)\n",
        "app/safe.py": "import logging\nlog = logging.getLogger()\nlog.info('user %s', mask_email(user.email))\n",
    })
    got = {(x["rule_id"], x["file"]) for x in P.scan(str(tmp_path), "r")}
    assert {("NM-PII-010", "app/service.py"), ("NM-PII-011", "app/service.py"), ("NM-PII-012", "app/service.py"),
            ("NM-PII-013", "app/service.py"), ("NM-PII-012", "web/app.ts")} <= got
    assert not any(file == "app/safe.py" for _, file in got)


def test_inventory_and_storage(tmp_path):
    _write(tmp_path, {
        "app/models.py": "class Customer(Base):\n    email = Column(String)\n    aadhaar_number = Column(String)\n"
                         "    pan_number_enc = Column(EncryptedType(String, key))\n    card_cvv = Column(String)\n"
                         "    diagnosis = Column(Text)\n",
        "db/schema.sql": "CREATE TABLE patients (\n  id uuid,\n  ssn varchar(11),\n  date_of_birth date\n);\n",
    })
    f = P.scan(str(tmp_path), "r")
    inv = next(x for x in f if x["rule_id"] == "NM-PII-001")
    assert {"contact", "government_id", "health", "dob"} <= set(inv["inventory"])
    risky = next(x for x in f if x["rule_id"] == "NM-PII-002")
    assert risky["severity"] == "medium"
    got = {(x["rule_id"], x.get("field")) for x in f}
    assert ("NM-PII-020", "aadhaar_number") in got and ("NM-PII-020", "ssn") in got
    assert ("NM-PII-021", "card_cvv") in got
    assert ("NM-PII-020", "pan_number_enc") not in got
    assert all("GDPR" in " ".join(x["obligations"]) or "PCI" in " ".join(x["obligations"]) for x in f)
