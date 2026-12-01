"""Phase IV: PDF Text & Image OCR Extractor (with Tesseract, Windows WinRT OCR, and Office XML support)."""

import os
import re
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET
import zipfile
import zlib
from typing import Tuple

TEXT_EXTENSIONS = {
    ".txt", ".md", ".csv", ".tsv", ".json", ".xml", ".yaml", ".yml", ".ini", ".cfg",
    ".conf", ".env", ".log", ".sql", ".html", ".htm", ".css", ".js", ".ts", ".py",
    ".c", ".cpp", ".h", ".hpp", ".java", ".sh", ".ps1", ".bat",
}
IMAGE_EXTENSIONS = {".png", ".jpg", ".jpeg", ".bmp", ".tiff", ".webp"}


def extract_pdf_text(filepath: str) -> str:
    """Extracts text from uncompressed & FlateDecode PDF streams in pure Python."""
    try:
        with open(filepath, "rb") as f:
            raw = f.read()
    except OSError:
        return ""

    chunks = []
    # Decompress FlateDecode streams
    for m in re.finditer(rb"stream\r?\n(.*?)\r?\nendstream", raw, re.DOTALL):
        stream_data = m.group(1)
        text_bytes = stream_data
        try:
            text_bytes = zlib.decompress(stream_data)
        except Exception:
            pass
        decoded = text_bytes.decode("latin-1", errors="ignore")
        # Extract PDF text operators: (text) Tj and [(text)...] TJ
        for tj in re.findall(r"\(([^()\\]*(?:\\.[^()\\]*)*)\)\s*Tj", decoded):
            chunks.append(tj.replace("\\(", "(").replace("\\)", ")").replace("\\\\", "\\"))
        for tj_arr in re.findall(r"\[(.*?)\]\s*TJ", decoded, re.DOTALL):
            parts = re.findall(r"\(([^()\\]*(?:\\.[^()\\]*)*)\)", tj_arr)
            if parts:
                chunks.append("".join(parts))

    # Fallback: printable ASCII runs if PDF uses plain literals
    if not chunks:
        ascii_runs = re.findall(rb"[A-Za-z0-9@._:/+\-\s]{12,}", raw)
        chunks = [r.decode("ascii", errors="ignore") for r in ascii_runs[:200]]

    return "\n".join(chunks).strip()


def extract_office_xml_text(filepath: str) -> str:
    """Extracts text from .docx or .xlsx zip XML containers."""
    try:
        texts = []
        with zipfile.ZipFile(filepath, "r") as zf:
            for name in zf.namelist():
                if name.endswith(".xml") and ("document" in name or "sharedStrings" in name or "sheet" in name):
                    xml_bytes = zf.read(name)
                    root = ET.fromstring(xml_bytes)
                    for elem in root.iter():
                        if elem.text and elem.text.strip():
                            texts.append(elem.text.strip())
        return " ".join(texts)
    except Exception:
        return ""


def _ocr_with_tesseract(filepath: str) -> str:
    if not shutil.which("tesseract"):
        return ""
    try:
        res = subprocess.run(
            ["tesseract", filepath, "stdout", "--psm", "6"],
            capture_output=True,
            text=True,
            timeout=15,
        )
        if res.returncode == 0:
            return res.stdout.strip()
    except Exception:
        pass
    return ""


def _ocr_with_windows_winrt(filepath: str) -> str:
    if sys.platform != "win32":
        return ""
    ps_file = os.path.join(os.path.dirname(__file__), "winrt_ocr.ps1")
    if not os.path.exists(ps_file):
        return ""
    try:
        res = subprocess.run(
            ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", ps_file, os.path.abspath(filepath)],
            capture_output=True,
            text=True,
            timeout=20,
        )
        if res.returncode == 0 and res.stdout.strip():
            return res.stdout.strip()
    except Exception:
        pass
    return ""


def _ocr_image_metadata_fallback(filepath: str) -> str:
    try:
        from PIL import Image
        with Image.open(filepath) as img:
            info_parts = [f"{k}: {v}" for k, v in (img.info or {}).items() if isinstance(v, (str, bytes))]
            return " ".join(info_parts)
    except Exception:
        return ""


def extract_text_from_file(filepath: str) -> Tuple[str, bool, str]:
    """
    Returns (extracted_text, ocr_used, extraction_method).
    """
    ext = os.path.splitext(filepath)[1].lower()

    if ext in TEXT_EXTENSIONS or ext == "":
        try:
            with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
                return f.read(300_000), False, "direct_text"
        except OSError:
            return "", False, "unreadable"

    if ext == ".pdf":
        text = extract_pdf_text(filepath)
        return text, True, "pdf_stream_ocr"

    if ext in (".docx", ".xlsx"):
        text = extract_office_xml_text(filepath)
        return text, False, "office_xml"

    if ext in IMAGE_EXTENSIONS:
        txt = _ocr_with_tesseract(filepath)
        if txt:
            return txt, True, "tesseract_ocr"
        txt = _ocr_with_windows_winrt(filepath)
        if txt:
            return txt, True, "windows_winrt_ocr"
        txt = _ocr_image_metadata_fallback(filepath)
        return txt, True, "image_metadata_fallback"

    # Generic fallback for unknown extensions
    try:
        with open(filepath, "rb") as f:
            sample = f.read(65536)
        printable = sum(1 for b in sample if 32 <= b <= 126 or b in (9, 10, 13))
        if sample and (printable / len(sample)) >= 0.8:
            return sample.decode("utf-8", errors="ignore"), False, "text_heuristic"
    except OSError:
        pass
    return "", False, "binary"
