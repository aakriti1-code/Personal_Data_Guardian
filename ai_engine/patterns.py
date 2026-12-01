"""Phase III: Intelligent Sensitive Data Pattern & Entity Detector (NLP + Checksums)."""

import re
from typing import Any, Dict, List

# Verhoeff tables for Aadhaar 12-digit checksum validation
_VERHOEFF_D = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
    [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
    [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
    [4, 0, 1, 2, 3, 9, 5, 6, 7, 8],
    [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
    [6, 5, 9, 8, 7, 1, 0, 4, 3, 2],
    [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
    [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
    [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
]
_VERHOEFF_P = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
    [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
    [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
    [9, 4, 5, 3, 1, 2, 6, 8, 7, 0],
    [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
    [2, 7, 9, 3, 8, 0, 6, 4, 1, 5],
    [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
]


def is_valid_verhoeff(digits: str) -> bool:
    if len(digits) != 12 or not digits.isdigit() or digits[0] in ("0", "1"):
        return False
    c = 0
    for i, ch in enumerate(reversed(digits)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[i % 8][int(ch)]]
    return c == 0


def is_valid_luhn(digits: str) -> bool:
    if not (13 <= len(digits) <= 19) or not digits.isdigit():
        return False
    if len(set(digits)) == 1:
        return False
    total = 0
    reverse = digits[::-1]
    for idx, ch in enumerate(reverse):
        n = int(ch)
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def mask_value(val: str, keep_start: int = 2, keep_end: int = 4) -> str:
    clean = val.strip()
    if len(clean) <= keep_start + keep_end:
        return "*" * len(clean)
    return clean[:keep_start] + ("*" * (len(clean) - keep_start - keep_end)) + clean[-keep_end:]


AADHAAR_RE = re.compile(r"\b([2-9]\d{3}[\s-]?\d{4}[\s-]?\d{4})\b")
PAN_RE = re.compile(r"\b([A-Z]{3}[PCHABGJLFT][A-Z]\d{4}[A-Z])\b")
PAN_LOOSE_RE = re.compile(r"\b([A-Z]{5}\d{4}[A-Z])\b")
PHONE_RE = re.compile(r"(?<!\d)((?:\+91[\s-]?)?[6-9]\d{9}|(?:\+\d{1,3}[\s-]?)?\(?\d{3}\)?[\s.-]\d{3}[\s.-]\d{4})(?!\d)")
EMAIL_RE = re.compile(r"\b([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})\b")
IFSC_RE = re.compile(r"\b([A-Z]{4}0[A-Z0-9]{6})\b")
BANK_ACCT_CONTEXT_RE = re.compile(
    r"(?i)\b(?:bank\s*account|account\s*(?:no|number|num|#)|a/c\s*(?:no)?|acct\s*(?:no)?|savings\s*account|iban)\s*[:=\-#]?\s*([A-Z]{0,2}\d{9,18})\b"
)
CARD_RE = re.compile(r"(?<!\d)((?:\d{4}[\s-]?){3}\d{1,7}|\d{13,19})(?!\d)")
PASSWORD_RE = re.compile(
    r"(?i)\b(password|passwd|pwd|passcode|secret_key|api_key|access_token|private_key|auth_token|pin)\b\s*[:=]\s*[\"']?([^\s\"',;]{4,64})[\"']?"
)
PRIVATE_KEY_RE = re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----")
PASSPORT_RE = re.compile(r"(?i)\b(?:passport(?:\s*(?:no|number|#))?\s*[:=\-]?\s*([A-Z][0-9]{7}))\b")

SENSITIVE_KEYWORDS = [
    "aadhaar", "aadhar", "uidai", "pan card", "permanent account number",
    "passport", "driving license", "voter id", "credit card", "debit card",
    "cvv", "pin", "otp", "bank account", "ifsc", "iban", "swift",
    "password", "passwd", "secret", "api_key", "private_key", "confidential",
    "restricted", "kyc", "salary", "income tax", "ssn", "medical record",
    "dob", "date of birth", "netbanking", "upi pin"
]

PERSONAL_DOC_SIGNALS = {
    "Aadhaar / Identity Document": ["aadhaar", "aadhar", "uidai", "unique identification", "enrolment"],
    "PAN / Tax Document": ["permanent account number", "income tax department", "pan card", "form 16", "itr"],
    "Banking / Financial Record": ["bank account", "ifsc", "savings account", "account statement", "iban", "balance", "branch"],
    "Payment Card Details": ["credit card", "debit card", "cvv", "expiry", "cardholder", "mastercard", "visa", "rupay"],
    "Credentials / Secrets": ["password", "api_key", "secret_key", "private key", "access_token", "bearer", ".env"],
    "Passport / Travel ID": ["passport", "nationality", "place of issue", "visa"],
    "HR / Medical / Personal": ["salary slip", "payslip", "resume", "curriculum vitae", "medical", "diagnosis", "prescription"],
}


def detect_entities(text: str) -> Dict[str, Any]:
    """Extracts sensitive PII, financial info, credentials, doc types, and keywords."""
    findings: List[Dict[str, Any]] = []
    counts: Dict[str, int] = {
        "aadhaar": 0,
        "pan": 0,
        "phone": 0,
        "email": 0,
        "bank_account": 0,
        "card": 0,
        "password_secret": 0,
        "personal_doc_signal": 0,
        "sensitive_keyword": 0,
    }

    seen_values = set()

    # 1. Aadhaar-like numbers
    for m in AADHAAR_RE.finditer(text):
        raw = m.group(1)
        digits = re.sub(r"\D", "", raw)
        if digits in seen_values:
            continue
        seen_values.add(digits)
        verhoeff = is_valid_verhoeff(digits)
        counts["aadhaar"] += 1
        findings.append({
            "type": "Aadhaar-like Number",
            "category": "aadhaar",
            "masked_value": mask_value(digits, 2, 4),
            "verified": verhoeff,
            "confidence": 0.96 if verhoeff else 0.78,
        })

    # 2. PAN-like numbers
    for m in PAN_RE.finditer(text):
        val = m.group(1)
        if val in seen_values:
            continue
        seen_values.add(val)
        counts["pan"] += 1
        findings.append({
            "type": "PAN-like Number",
            "category": "pan",
            "masked_value": mask_value(val, 2, 2),
            "verified": True,
            "confidence": 0.94,
        })
    for m in PAN_LOOSE_RE.finditer(text):
        val = m.group(1)
        if val in seen_values:
            continue
        seen_values.add(val)
        counts["pan"] += 1
        findings.append({
            "type": "PAN-like Number",
            "category": "pan",
            "masked_value": mask_value(val, 2, 2),
            "verified": False,
            "confidence": 0.72,
        })

    # 3. Credit / Debit card numbers (checked before phone to avoid overlap)
    card_digit_spans = set()
    for m in CARD_RE.finditer(text):
        raw = m.group(1)
        digits = re.sub(r"\D", "", raw)
        if not (13 <= len(digits) <= 19):
            continue
        if digits in seen_values:
            continue
        luhn_ok = is_valid_luhn(digits)
        # Require Luhn validity OR card keyword nearby so random 16-digit IDs aren't false positives
        window = text[max(0, m.start() - 40): min(len(text), m.end() + 40)].lower()
        has_card_ctx = any(w in window for w in ("card", "visa", "master", "rupay", "amex", "cvv", "exp"))
        if luhn_ok or has_card_ctx:
            seen_values.add(digits)
            card_digit_spans.add(digits)
            counts["card"] += 1
            findings.append({
                "type": "Credit/Debit Card Info",
                "category": "card",
                "masked_value": mask_value(digits, 4, 4),
                "verified": luhn_ok,
                "confidence": 0.97 if luhn_ok else 0.74,
            })

    # 4. Bank account info & IFSC
    for m in BANK_ACCT_CONTEXT_RE.finditer(text):
        val = m.group(1)
        if val in seen_values or val in card_digit_spans:
            continue
        seen_values.add(val)
        counts["bank_account"] += 1
        findings.append({
            "type": "Bank Account Number",
            "category": "bank_account",
            "masked_value": mask_value(val, 2, 4),
            "verified": True,
            "confidence": 0.90,
        })
    for m in IFSC_RE.finditer(text):
        val = m.group(1)
        if val in seen_values:
            continue
        seen_values.add(val)
        counts["bank_account"] += 1
        findings.append({
            "type": "Bank IFSC Code",
            "category": "bank_account",
            "masked_value": mask_value(val, 4, 2),
            "verified": True,
            "confidence": 0.88,
        })

    # 5. Phone numbers
    for m in PHONE_RE.finditer(text):
        raw = m.group(1)
        digits = re.sub(r"\D", "", raw)
        if digits in seen_values or any(digits in c for c in card_digit_spans):
            continue
        # Skip if substring of an Aadhaar already captured
        if any(digits in sv for sv in seen_values if len(sv) >= 12):
            continue
        seen_values.add(digits)
        counts["phone"] += 1
        findings.append({
            "type": "Phone Number",
            "category": "phone",
            "masked_value": mask_value(digits, 2, 3),
            "verified": len(digits) in (10, 11, 12),
            "confidence": 0.89,
        })

    # 6. Email addresses
    for m in EMAIL_RE.finditer(text):
        val = m.group(1).lower()
        if val in seen_values:
            continue
        seen_values.add(val)
        counts["email"] += 1
        local, _, domain = val.partition("@")
        findings.append({
            "type": "Email Address",
            "category": "email",
            "masked_value": f"{mask_value(local, 2, 1)}@{domain}",
            "verified": True,
            "confidence": 0.95,
        })

    # 7. Password-like text & private keys
    for m in PASSWORD_RE.finditer(text):
        key_name = m.group(1)
        secret_val = m.group(2)
        sig = f"pwd:{key_name}:{secret_val}"
        if sig in seen_values:
            continue
        seen_values.add(sig)
        counts["password_secret"] += 1
        findings.append({
            "type": f"Password/Secret ({key_name})",
            "category": "password_secret",
            "masked_value": f"{key_name}={mask_value(secret_val, 1, 1)}",
            "verified": True,
            "confidence": 0.93,
        })
    if PRIVATE_KEY_RE.search(text):
        counts["password_secret"] += 1
        findings.append({
            "type": "Private Cryptographic Key",
            "category": "password_secret",
            "masked_value": "-----BEGIN PRIVATE KEY-----",
            "verified": True,
            "confidence": 0.99,
        })

    # 8. Personal document signals
    lower_text = text.lower()
    detected_doc_types = []
    for m in PASSPORT_RE.finditer(text):
        counts["personal_doc_signal"] += 1
        findings.append({
            "type": "Passport Number",
            "category": "personal_doc_signal",
            "masked_value": mask_value(m.group(1), 2, 2),
            "verified": True,
            "confidence": 0.90,
        })
    for doc_name, cues in PERSONAL_DOC_SIGNALS.items():
        matched_cues = [c for c in cues if c in lower_text]
        if len(matched_cues) >= 2 or (len(matched_cues) == 1 and doc_name in ("Aadhaar / Identity Document", "PAN / Tax Document")):
            detected_doc_types.append(doc_name)
            counts["personal_doc_signal"] += 1

    # 9. Sensitive keywords
    matched_keywords = []
    for kw in SENSITIVE_KEYWORDS:
        if re.search(rf"(?<!\w){re.escape(kw)}(?!\w)", lower_text):
            matched_keywords.append(kw)
    counts["sensitive_keyword"] = len(matched_keywords)

    return {
        "findings": findings,
        "counts": counts,
        "matched_keywords": matched_keywords,
        "detected_doc_types": detected_doc_types,
    }
