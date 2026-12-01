"""Main Python AI/ML + OCR Analyzer CLI for Personal Data Guardian."""

import argparse
import json
import os
import sys
from typing import Any, Dict, List

sys.path.insert(0, os.path.dirname(__file__))

from ml_classifier import classify_document
from ocr_extractor import extract_text_from_file
from patterns import detect_entities
from risk_scorer import compute_risk_score


def analyze_single_file(filepath: str, metadata: Dict[str, Any] = None) -> Dict[str, Any]:
    meta = metadata or {}
    text, ocr_used, extraction_method = extract_text_from_file(filepath)
    entity_result = detect_entities(text)
    ml_result = classify_document(text, entity_result)
    risk_result = compute_risk_score(
        entity_result,
        ml_result,
        entropy=float(meta.get("entropy", 0.0)),
        is_duplicate=bool(meta.get("is_duplicate", False)),
    )

    return {
        "path": filepath,
        "name": os.path.basename(filepath),
        "ocr_used": ocr_used,
        "extraction_method": extraction_method,
        "extracted_preview": text[:240].replace("\n", " ").strip(),
        "findings": entity_result["findings"],
        "counts": entity_result["counts"],
        "matched_keywords": sorted(
            set(entity_result["matched_keywords"] + list(meta.get("matched_keywords", [])))
        ),
        "detected_doc_types": entity_result["detected_doc_types"],
        "ml_label": ml_result["ml_label"],
        "ml_confidence": ml_result["ml_confidence"],
        "sensitive_probability": ml_result["sensitive_probability"],
        "doc_category": ml_result["doc_category"],
        "model_backend": ml_result["model_backend"],
        "risk_score": risk_result["risk_score"],
        "severity": risk_result["severity"],
        "warnings": risk_result["warnings"],
    }


def analyze_directory(target: str) -> Dict[str, Any]:
    results: List[Dict[str, Any]] = []
    if os.path.isfile(target):
        results.append(analyze_single_file(target))
    elif os.path.isdir(target):
        for root, dirs, files in os.walk(target):
            dirs[:] = [d for d in dirs if d not in ("node_modules", ".git", "__pycache__", "build")]
            for fname in files:
                results.append(analyze_single_file(os.path.join(root, fname)))
    return {"total_analyzed": len(results), "files": results}


def main():
    parser = argparse.ArgumentParser(description="Personal Data Guardian AI/ML & OCR Engine")
    parser.add_argument("target", nargs="?", help="File or directory path to analyze")
    parser.add_argument("--scanner-json", help="Path to C/C++ scanner JSON output to enrich")
    args = parser.parse_args()

    if args.scanner_json:
        with open(args.scanner_json, "r", encoding="utf-8") as f:
            scanner_data = json.load(f)

        dup_paths = set()
        for grp in scanner_data.get("exact_duplicate_groups", []):
            for p in grp[1:]:
                dup_paths.add(os.path.normpath(p))

        enriched = []
        for item in scanner_data.get("files", []):
            p = item["path"]
            is_dup = os.path.normpath(p) in dup_paths
            enriched.append(
                analyze_single_file(
                    p,
                    {
                        "entropy": item.get("entropy", 0.0),
                        "matched_keywords": item.get("matched_keywords", []),
                        "is_duplicate": is_dup,
                    },
                )
            )
        print(json.dumps({"total_analyzed": len(enriched), "files": enriched}))
        return

    if not args.target:
        parser.error("Provide a target path or --scanner-json")

    output = analyze_directory(args.target)
    print(json.dumps(output, indent=2))


if __name__ == "__main__":
    main()
