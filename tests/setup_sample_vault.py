"""Generate safe synthetic test files in sample_vault/ including PNG image for OCR and PDF."""

import os
import sys

ROOT = os.path.dirname(os.path.dirname(__file__))
VAULT = os.path.join(ROOT, "sample_vault")
sys.path.insert(0, os.path.join(ROOT, "ai_engine"))

from report_generator import generate_pdf_report

os.makedirs(VAULT, exist_ok=True)

# 1. Identity document (Aadhaar + PAN + Phone + Email)
with open(os.path.join(VAULT, "kyc_identity_notes.txt"), "w", encoding="utf-8") as f:
    f.write(
        "CONFIDENTIAL KYC RECORD\n"
        "Applicant: Aarav Sharma\n"
        "Aadhaar Number: 4991 1866 5246\n"
        "PAN Card: ABCDE1234F\n"
        "Phone: +91 9876543210\n"
        "Email: aarav.sharma@example.com\n"
        "Date of Birth: 1998-05-14\n"
    )

# 2. Exact duplicate copy of kyc_identity_notes.txt
with open(os.path.join(VAULT, "kyc_identity_notes_copy.txt"), "w", encoding="utf-8") as f:
    with open(os.path.join(VAULT, "kyc_identity_notes.txt"), "r", encoding="utf-8") as src:
        f.write(src.read())

# 3. Near-duplicate slightly edited copy
with open(os.path.join(VAULT, "kyc_identity_notes_v2.txt"), "w", encoding="utf-8") as f:
    f.write(
        "CONFIDENTIAL KYC RECORD UPDATED\n"
        "Applicant: Aarav Sharma\n"
        "Aadhaar Number: 4991 1866 5246\n"
        "PAN Card: ABCDE1234F\n"
        "Phone: +91 9876543210\n"
        "Email: aarav.sharma@example.com\n"
        "Date of Birth: 1998-05-14\n"
        "Status: Verified\n"
    )

# 4. Credentials & Secrets file
with open(os.path.join(VAULT, "prod_secrets_backup.env"), "w", encoding="utf-8") as f:
    f.write(
        "DB_HOST=10.0.0.15\n"
        "DB_PASSWORD=SuperSecretPass#2026\n"
        "API_KEY=sk_live_demo_9988776655443322\n"
        "PIN=4829\n"
        "-----BEGIN PRIVATE KEY-----\n"
        "MIIBVQIBADANBgkqhkiG9w0BAQEFAASCAT8wggE7AgEAAkEA\n"
    )

# 5. Clean non-sensitive academic file
with open(os.path.join(VAULT, "dsa_lecture_notes.txt"), "w", encoding="utf-8") as f:
    f.write(
        "Data Structures and Algorithms Summary\n"
        "Topics: Hash Tables, Trie Prefix Trees, Inverted Index, QuickSort, Binary Heaps.\n"
        "Time complexity of QuickSort average case is O(n log n).\n"
        "This file contains no personal or sensitive user data.\n"
    )

# 6. Clean grocery list
with open(os.path.join(VAULT, "weekend_groceries.txt"), "w", encoding="utf-8") as f:
    f.write("Grocery List:\n- Apples\n- Bananas\n- Milk\n- Whole wheat bread\n- Coffee beans\n")

# 7. Real PDF file with Bank Account + Credit Card info (for Phase IV PDF extraction test)
pdf_payload = {
    "username": "sample_generator",
    "summary": {"target_path": "Bank Statement", "total_files": 1, "sensitive_files": 1, "avg_risk_score": 85, "max_risk_score": 85},
    "files": [{
        "file_name": "Bank Account 987654321012 IFSC SBIN0001234",
        "file_path": "Credit Card 4111 1111 1111 1111 CVV 999",
        "risk_score": 85,
        "severity": "Critical",
        "ml_label": "sensitive",
        "doc_category": "Financial / Banking",
        "findings": [{"type": "Bank Account", "masked_value": "98******1012"}]
    }]
}
generate_pdf_report(pdf_payload, os.path.join(VAULT, "bank_card_statement.pdf"))

# 8. Real PNG Image containing Aadhaar & Phone text (for Phase IV Image OCR test)
try:
    from PIL import Image, ImageDraw, ImageFont
    img = Image.new("RGB", (900, 320), color=(255, 255, 255))
    draw = ImageDraw.Draw(img)
    try:
        font = ImageFont.truetype("C:/Windows/Fonts/arial.ttf", 28)
    except Exception:
        font = ImageFont.load_default()
    draw.text((40, 40), "GOVERNMENT OF INDIA - AADHAAR", fill=(0, 0, 0), font=font)
    draw.text((40, 100), "Aadhaar No: 4991 1866 5246", fill=(0, 0, 0), font=font)
    draw.text((40, 160), "PAN: ABCDE1234F", fill=(0, 0, 0), font=font)
    draw.text((40, 220), "Phone: 9876543210", fill=(0, 0, 0), font=font)
    img.save(os.path.join(VAULT, "scanned_id_card.png"))
except Exception as e:
    print("Could not generate PNG:", e)

print(f"Generated synthetic test vault at: {VAULT}")
