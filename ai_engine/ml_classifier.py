"""Phase III & IV: AI/ML Document Sensitivity & Category Classifier."""

import math
import os
import pickle
from typing import Dict, List, Tuple

try:
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.linear_model import LogisticRegression
    from sklearn.pipeline import Pipeline
    HAS_SKLEARN = True
except ImportError:
    HAS_SKLEARN = False

MODEL_DIR = os.path.join(os.path.dirname(__file__), "models")
MODEL_PATH = os.path.join(MODEL_DIR, "pdg_classifier.pkl")

# Curated multi-domain training corpus (sensitive vs non-sensitive + doc categories)
TRAINING_SAMPLES: List[Tuple[str, str, str]] = [
    # (text, binary_label, doc_category)
    ("Government of India Aadhaar Unique Identification Authority UIDAI enrolment number 4567 8912 3456 DOB 1999", "sensitive", "Identity Document"),
    ("Income Tax Department Permanent Account Number PAN Card ABCDE1234F Father Name Date of Birth", "sensitive", "Identity Document"),
    ("Passport No K4829104 Republic of India Nationality Place of Issue Date of Expiry", "sensitive", "Identity Document"),
    ("Voter ID Election Commission Driving License KYC verification identity proof attached", "sensitive", "Identity Document"),
    ("Savings Bank Account Statement Account No 987654321012 IFSC SBIN0001234 Branch Balance INR", "sensitive", "Financial / Banking"),
    ("Credit Card Visa ending 4111 CVV 842 Expiry 09/28 Cardholder Billing Statement", "sensitive", "Financial / Banking"),
    ("Debit Card MasterCard PIN reset OTP 492810 netbanking transaction summary IBAN SWIFT", "sensitive", "Financial / Banking"),
    ("Salary Slip Payslip Employee ID Income Tax Deduction Form 16 CTC Gross Pay Bank Account", "sensitive", "Financial / Banking"),
    ("DB_PASSWORD=MySuperSecret99 API_KEY=sk_live_9988776655 AUTH_TOKEN=eyJhbGciOiJIUzI1NiJ9", "sensitive", "Credentials / Secrets"),
    ("ssh-rsa BEGIN RSA PRIVATE KEY server root passwd credentials configuration .env", "sensitive", "Credentials / Secrets"),
    ("login username admin password=Welcome@2026 database connection string secret_key", "sensitive", "Credentials / Secrets"),
    ("Confidential HR employee contact list phone +91 9876543210 email john.doe@company.com", "sensitive", "Personal Contact / HR"),
    ("Patient Medical Record Diagnosis Blood Report Prescription Hospital Confidential", "sensitive", "Personal Medical"),
    ("Resume Curriculum Vitae Phone 9811223344 Email candidate@mail.com Address DOB", "sensitive", "Personal Contact / HR"),
    ("Confidential internal audit report restricted distribution do not share", "sensitive", "Confidential Document"),
    ("def binary_search(arr, target): low, high = 0, len(arr) - 1 return mid algorithm complexity", "non-sensitive", "Source Code"),
    ("function renderDashboard() { const chart = document.getElementById('riskChart'); }", "non-sensitive", "Source Code"),
    ("SELECT id, title, created_at FROM articles WHERE published = 1 ORDER BY created_at DESC;", "non-sensitive", "Source Code"),
    ("#include <iostream> int main() { std::cout << \"Hello World\" << std::endl; return 0; }", "non-sensitive", "Source Code"),
    ("README Installation guide npm install python app.py open localhost in browser MIT License", "non-sensitive", "Technical Documentation"),
    ("Data Structures and Algorithms lecture notes trees graphs dynamic programming sorting", "non-sensitive", "Academic Notes"),
    ("Physics assignment Newton laws of motion kinetic energy conservation equations", "non-sensitive", "Academic Notes"),
    ("Weekly grocery shopping list apples bananas milk bread coffee beans olive oil pasta", "non-sensitive", "General / Personal Notes"),
    ("Travel itinerary weekend trip mountains hotel check in hiking trail weather forecast", "non-sensitive", "General / Personal Notes"),
    ("System startup completed successfully listening on port 4500 health check status ok", "non-sensitive", "System Logs"),
    ("Quarterly product roadmap UI redesign dark mode typography layout accessibility review", "non-sensitive", "Project Planning"),
    ("Meeting agenda sprint retrospective velocity charts unit testing coverage goals", "non-sensitive", "Project Planning"),
]


class PurePythonNB:
    """Zero-dependency Multinomial Naive Bayes fallback."""

    def __init__(self):
        self.class_counts: Dict[str, int] = {}
        self.word_counts: Dict[str, Dict[str, int]] = {}
        self.vocab = set()

    @staticmethod
    def _tokenize(text: str) -> List[str]:
        return [t.lower() for t in text.replace("=", " ").replace(":", " ").split() if len(t) > 1]

    def fit(self, texts: List[str], labels: List[str]):
        for text, lbl in zip(texts, labels):
            self.class_counts[lbl] = self.class_counts.get(lbl, 0) + 1
            wc = self.word_counts.setdefault(lbl, {})
            for tok in self._tokenize(text):
                self.vocab.add(tok)
                wc[tok] = wc.get(tok, 0) + 1

    def predict_proba(self, text: str) -> Dict[str, float]:
        tokens = self._tokenize(text)
        total_docs = sum(self.class_counts.values()) or 1
        v_size = len(self.vocab) or 1
        log_probs: Dict[str, float] = {}
        for lbl, c_count in self.class_counts.items():
            lp = math.log(c_count / total_docs)
            wc = self.word_counts[lbl]
            total_words = sum(wc.values())
            for tok in tokens:
                lp += math.log((wc.get(tok, 0) + 1) / (total_words + v_size))
            log_probs[lbl] = lp
        max_lp = max(log_probs.values())
        exps = {k: math.exp(v - max_lp) for k, v in log_probs.items()}
        denom = sum(exps.values()) or 1.0
        return {k: v / denom for k, v in exps.items()}


def train_and_save_models() -> Dict[str, str]:
    texts = [s[0] for s in TRAINING_SAMPLES]
    bin_labels = [s[1] for s in TRAINING_SAMPLES]
    cat_labels = [s[2] for s in TRAINING_SAMPLES]

    os.makedirs(MODEL_DIR, exist_ok=True)
    if HAS_SKLEARN:
        bin_pipe = Pipeline([
            ("tfidf", TfidfVectorizer(ngram_range=(1, 2), lowercase=True, stop_words="english")),
            ("clf", LogisticRegression(max_iter=1000, C=2.0)),
        ])
        bin_pipe.fit(texts, bin_labels)

        cat_pipe = Pipeline([
            ("tfidf", TfidfVectorizer(ngram_range=(1, 2), lowercase=True)),
            ("clf", LogisticRegression(max_iter=1000, C=2.0)),
        ])
        cat_pipe.fit(texts, cat_labels)

        bundle = {"backend": "sklearn", "binary": bin_pipe, "category": cat_pipe}
    else:
        bin_nb = PurePythonNB()
        bin_nb.fit(texts, bin_labels)
        cat_nb = PurePythonNB()
        cat_nb.fit(texts, cat_labels)
        bundle = {"backend": "pure_python_nb", "binary": bin_nb, "category": cat_nb}

    with open(MODEL_PATH, "wb") as f:
        pickle.dump(bundle, f)
    return {"status": "trained", "backend": bundle["backend"], "model_path": MODEL_PATH}


def _load_bundle():
    if not os.path.exists(MODEL_PATH):
        train_and_save_models()
    with open(MODEL_PATH, "rb") as f:
        return pickle.load(f)


_CACHED_BUNDLE = None


def classify_document(text: str, entity_summary: Dict = None) -> Dict:
    global _CACHED_BUNDLE
    if _CACHED_BUNDLE is None:
        _CACHED_BUNDLE = _load_bundle()

    sample = (text or "").strip()[:15000]
    if not sample:
        return {
            "ml_label": "non-sensitive",
            "ml_confidence": 0.90,
            "sensitive_probability": 0.10,
            "doc_category": "Empty / Binary",
            "model_backend": _CACHED_BUNDLE["backend"],
        }

    if _CACHED_BUNDLE["backend"] == "sklearn":
        bin_pipe = _CACHED_BUNDLE["binary"]
        cat_pipe = _CACHED_BUNDLE["category"]
        probs = bin_pipe.predict_proba([sample])[0]
        classes = list(bin_pipe.classes_)
        sens_prob = float(probs[classes.index("sensitive")]) if "sensitive" in classes else 0.5
        cat_probs = cat_pipe.predict_proba([sample])[0]
        cat_classes = list(cat_pipe.classes_)
        best_idx = int(cat_probs.argmax())
        doc_category = str(cat_classes[best_idx])
    else:
        probs = _CACHED_BUNDLE["binary"].predict_proba(sample)
        sens_prob = float(probs.get("sensitive", 0.5))
        cat_probs = _CACHED_BUNDLE["category"].predict_proba(sample)
        doc_category = max(cat_probs.items(), key=lambda kv: kv[1])[0]

    # Blend ML probability with deterministic Phase III entity evidence
    if entity_summary:
        counts = entity_summary.get("counts", {})
        strong_hits = (
            counts.get("aadhaar", 0)
            + counts.get("pan", 0)
            + counts.get("card", 0)
            + counts.get("bank_account", 0)
            + counts.get("password_secret", 0)
        )
        medium_hits = counts.get("phone", 0) + counts.get("email", 0)
        if strong_hits > 0:
            sens_prob = max(sens_prob, min(0.99, 0.78 + 0.06 * strong_hits))
        elif medium_hits >= 2:
            sens_prob = max(sens_prob, 0.68)

        # Refine category from detected doc types if available
        doc_types = entity_summary.get("detected_doc_types") or []
        if doc_types:
            doc_category = doc_types[0]

    ml_label = "sensitive" if sens_prob >= 0.5 else "non-sensitive"
    confidence = sens_prob if ml_label == "sensitive" else (1.0 - sens_prob)

    return {
        "ml_label": ml_label,
        "ml_confidence": round(confidence, 4),
        "sensitive_probability": round(sens_prob, 4),
        "doc_category": doc_category,
        "model_backend": _CACHED_BUNDLE["backend"],
    }
