"""Phase IV: Composite Risk Scoring Engine."""

from typing import Any, Dict, List


WEIGHTS = {
    "aadhaar": 35,
    "pan": 32,
    "card": 38,
    "password_secret": 36,
    "bank_account": 28,
    "personal_doc_signal": 18,
    "phone": 12,
    "email": 8,
    "sensitive_keyword": 5,
}


def compute_risk_score(
    entity_result: Dict[str, Any],
    ml_result: Dict[str, Any],
    entropy: float = 0.0,
    is_duplicate: bool = False,
) -> Dict[str, Any]:
    counts = entity_result.get("counts", {})
    score = 0.0

    # Entity contributions with diminishing returns for repeated items of the same type
    for key, weight in WEIGHTS.items():
        n = int(counts.get(key, 0))
        if n > 0:
            multiplier = 1.0 + min(n - 1, 4) * 0.25
            score += weight * multiplier

    # ML probability contribution
    sens_prob = float(ml_result.get("sensitive_probability", 0.0))
    if sens_prob >= 0.5:
        score += 18.0 * sens_prob

    # High entropy warning for secret-like text files
    if entropy > 4.9:
        score += 10.0

    # Duplicate copies increase exposure surface
    if is_duplicate and score > 0:
        score += 8.0

    final_score = int(min(100, round(score)))

    if final_score >= 80:
        severity = "Critical"
    elif final_score >= 55:
        severity = "High"
    elif final_score >= 30:
        severity = "Medium"
    elif final_score >= 10:
        severity = "Low"
    else:
        severity = "Safe"

    warnings: List[str] = []
    if counts.get("aadhaar", 0):
        warnings.append(f"Exposed Aadhaar-like number(s) detected ({counts['aadhaar']})")
    if counts.get("pan", 0):
        warnings.append(f"Exposed PAN-like number(s) detected ({counts['pan']})")
    if counts.get("card", 0):
        warnings.append(f"Credit/Debit card number(s) detected ({counts['card']})")
    if counts.get("password_secret", 0):
        warnings.append(f"Plaintext password or private key detected ({counts['password_secret']})")
    if counts.get("bank_account", 0):
        warnings.append(f"Bank account / IFSC info detected ({counts['bank_account']})")
    if counts.get("phone", 0) or counts.get("email", 0):
        warnings.append("Personal contact details (phone/email) exposed")
    if is_duplicate and final_score >= 30:
        warnings.append("Duplicate copy multiplies sensitive data exposure")

    return {
        "risk_score": final_score,
        "severity": severity,
        "warnings": warnings,
    }
