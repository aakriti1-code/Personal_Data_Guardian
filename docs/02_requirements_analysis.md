# Phase I: Requirements Analysis

## 1. Functional Requirements

### Phase I — Foundation & Basic Scanning
- Recursive low-level file handling and binary/text inspection in C (`c_file_utils.c`).
- Core Data Structures & Algorithms (DSA) in C++ (`dsa_engine.cpp`):
  - **Hash Table** for O(1) duplicate content-hash lookup.
  - **Trie (Prefix Tree)** for fast multi-keyword sensitive term matching.
  - **Inverted Index** for fast keyword-to-file searching.
  - **QuickSort / MergeSort & Max-Heap** for sorting and top-K risk indexing.
  - **SimHash + Hamming Distance** for near-duplicate / similar file detection.
- Version control structure via Git & GitHub workflow.

### Phase II — Web Application & Database
- **Frontend (`HTML + CSS + JS`)**:
  - User Login & Registration screen.
  - Interactive Security Dashboard with Scan trigger button, File List, Security Status indicators, Warning Messages, and Reports view.
- **Backend (`Node.js + Express`)**:
  - RESTful APIs bridging Frontend, C/C++ Scanner, Python AI/ML Engine, and Database.
  - User Management (authentication, roles: `user` and `admin`).
- **Database (`MySQL` with zero-config embedded SQLite fallback)**:
  - Persistent storage for `users`, `files`, `scan_sessions`, `scan_results`, `security_logs`, `quarantine_items`, `monitored_folders`, and `notifications`.

### Phase III — AI/ML & Intelligent Detection (`Python + AI/ML`)
Detect and classify:
- Aadhaar-like numbers (12-digit pattern + Verhoeff checksum confidence boost)
- PAN-like numbers (`[A-Z]{5}[0-9]{4}[A-Z]`)
- Phone numbers (Indian & international formats)
- Email addresses
- Bank account numbers & IFSC / routing metadata
- Credit / debit card numbers (13–19 digits + Luhn validation)
- Password-like text, secrets, and API tokens
- Personal documents (resume, passport, Aadhaar/PAN, tax, medical, salary slip)
- Sensitive keywords (confidential, secret, OTP, CVV, PIN, SSN, KYC, etc.)
- ML document classification (`sensitive` vs `non-sensitive`) with confidence score.

### Phase IV — Advanced Security & Final Product
- Real-time folder monitoring & automatic scanning of downloaded files.
- Duplicate & near-duplicate (similar) file detection.
- Composite Risk Scoring (`0–100`, severity `Safe / Low / Medium / High / Critical`).
- PDF & image OCR text extraction.
- AI-based document classification & category tagging.
- Complete Scan History & Security Reports.
- Admin Dashboard (user management, system-wide stats, audit logs).
- Desktop / Email alert notifications (in-app real-time alerts, OS desktop toast/notification hook, SMTP/mock email dispatch log).
- File Quarantine vault (move/isolate, restore, permanent delete).
- Export Security Report as PDF & Password-Protected Report (encrypted PDF + encrypted ZIP bundle).

## 2. Non-Functional Requirements
- **Performance**: C/C++ scanner filters and indexes files before invoking deeper AI/ML/OCR analysis.
- **Security**: Salted PBKDF2 password hashing, HMAC-signed auth tokens, parameterized SQL queries, path traversal protection, isolated quarantine vault.
- **Portability**: Works cleanly on Windows/Linux/macOS; uses MySQL 8.0 when configured and falls back seamlessly to embedded SQLite for zero-friction evaluation.
