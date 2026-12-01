# Phase I: System Architecture

## Architecture Overview

```
                     +-----------------------------------+
                     |      PERSONAL DATA GUARDIAN       |
                     +-----------------------------------+
                            /                     \
                           v                       v
           +-------------------------+   +-------------------------+
           |        Frontend         |   |         Backend         |
           |    HTML + CSS + JS      |   |    Node.js + Express    |
           +-------------------------+   +-------------------------+
                            \                     /
                             v                   v
                     +-----------------------------------+
                     |        RESTful Express APIs       |
                     +-----------------------------------+
                      /               |                \
                     v                v                 v
        +-----------------+  +-----------------+  +-----------------+
        |  C / C++ File   |  |  Python AI/ML   |  | MySQL Database  |
        |  Scanner & DSA  |  |  OCR / NLP / ML |  | (Users, Files,  |
        |                 |  |                 |  |  Scans, Logs)   |
        +-----------------+  +-----------------+  +-----------------+
                      \               |                /
                       v              v               v
                     +-----------------------------------+
                     |           Risk Analysis           |
                     +-----------------------------------+
                                      |
                                      v
                     +-----------------------------------+
                     |        Security Dashboard         |
                     +-----------------------------------+
```

## Module Responsibilities

| Layer | Technology | Responsibility |
| :--- | :--- | :--- |
| **Low-level File Handling** | C (`c_file_utils.c`) | Fast buffered I/O, magic-byte file type detection, Shannon entropy calculation, FNV-1a 64-bit hashing, binary vs text detection |
| **DSA & Indexing Engine** | C++ (`dsa_engine.cpp`) | Hash Table (exact duplicates), SimHash (near-duplicates), Trie (keyword matching), Inverted Index (keyword search), QuickSort & Max-Heap (risk ranking) |
| **AI/ML, NLP & OCR** | Python (`ai_engine/`) | Regex + Verhoeff/Luhn validators, TF-IDF + LogisticRegression classifier, PDF/Image OCR, composite Risk Scorer, real-time watcher, PDF & password-protected report generator |
| **API & Orchestration** | Node.js + Express (`backend/`) | Authentication, user management, scan orchestration, quarantine management, real-time folder monitoring, notifications |
| **Persistence** | MySQL (`database/schema.sql`) | Users, scanned files, scan sessions, detailed findings, security logs, quarantine records, monitored folders, notifications |
| **Security Dashboard** | HTML + CSS + JS (`frontend/`) | Interactive dashboard, login, scan controls, file explorer, warnings, reports, admin panel, PDF export |
