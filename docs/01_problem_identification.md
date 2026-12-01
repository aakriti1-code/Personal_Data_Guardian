# Phase I: Problem Identification — Personal Data Guardian

## 1. Background & Problem Statement
Individuals, students, and organizations store thousands of unstructured files—documents, screenshots, spreadsheets, PDFs, notes, and downloads—across local folders. Over time, sensitive Personally Identifiable Information (PII) and credentials (such as Aadhaar numbers, PAN cards, phone numbers, email addresses, bank account details, credit/debit card numbers, and plaintext passwords) accumulate unnoticed in unsecured directories.

Without automated visibility and proactive protection:
- Users cannot easily locate which files expose sensitive data.
- Downloaded files and screenshots containing identity documents remain unmonitored.
- Duplicate or near-duplicate copies of sensitive documents multiply risk exposure.
- Manual inspection is error-prone and cannot scale across large directory trees.

## 2. Proposed Solution: Personal Data Guardian
**Personal Data Guardian** is a full-stack local security & privacy auditing platform combining:
1. **C / C++ Low-Level File Scanner & DSA Engine**: Fast recursive directory traversal, magic-byte inspection, FNV-1a/SHA-inspired content hashing, SimHash near-duplicate detection, Trie-based keyword matching, Inverted Index search, and Heap/QuickSort risk ranking.
2. **Python AI/ML, NLP & OCR Engine**: Regex + checksum-verified entity extraction (Verhoeff for Aadhaar, Luhn for payment cards), TF-IDF + Logistic Regression / Naive Bayes sensitivity classifier, PDF text extraction, and image/PDF OCR.
3. **Node.js + Express REST APIs & MySQL Database**: Authentication, user management, scan orchestration, persistent scan history, security logs, quarantine vault management, and real-time folder monitoring.
4. **HTML + CSS + JS Interactive Security Dashboard**: Login/registration, one-click & scheduled scanning, interactive file explorer, security warnings, risk score visualization, admin dashboard, notifications, and PDF/password-protected security report export.

## 3. Target Users & Scope
- **Personal Users**: Audit personal folders (`Documents`, `Downloads`, project folders) and quarantine exposed sensitive files.
- **Security Administrators**: Monitor multi-user scan activity, security logs, active folder watchers, and organization-wide risk posture via the Admin Dashboard.
