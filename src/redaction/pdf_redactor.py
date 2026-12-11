import re
import zlib
import unicodedata
import warnings
warnings.filterwarnings("ignore", category=FutureWarning, module="fitz")
from pathlib import Path
from typing import List, Tuple, Set
from src.detection.schemas import DetectedSpan
from src.detection.entity_linker import EntityLinker
from src.detection.rules.regex_rules import COMMON_STOPWORDS, DISALLOWED_NAME_TOKENS, STREET_SUFFIXES, detect_by_rules
from src.redaction.text_redactor import VerificationFailedError

def normalize_text_for_audit(s: str) -> str:
    """
    Normalizes string by removing diacritics, spaces, and punctuation
    to ensure hidden, split, or formatted PII cannot evade detection.
    """
    if not s:
        return ""
    nfkd = unicodedata.normalize('NFKD', s)
    stripped = "".join(c for c in nfkd if not unicodedata.combining(c))
    return "".join(c for c in stripped.lower() if c.isalnum())

def secondary_pdf_stream_extractor(pdf_bytes: bytes) -> str:
    """
    Independent pure-Python secondary PDF text extractor:
    Decompresses raw FlateDecode content streams and extracts string literals
    without relying on PyMuPDF's text rendering engine.
    Excludes PDF cross-reference (xref) offset tables and raw PDF object indexing numbers
    to prevent accidental false-positive leakage alarms on digit sequences.
    """
    extracted_fragments = []
    
    # 1. Extract string literals from decompressed content streams
    stream_pattern = re.compile(rb'stream[\r\n]+(.*?)[\r\n]+endstream', re.DOTALL)
    for match in stream_pattern.finditer(pdf_bytes):
        stream_data = match.group(1)
        # Try zlib decompression
        decompressed = None
        for wbits in [zlib.MAX_WBITS, -zlib.MAX_WBITS, zlib.MAX_WBITS | 16]:
            try:
                decompressed = zlib.decompress(stream_data, wbits)
                break
            except Exception:
                continue
        
        target_bytes = decompressed if decompressed is not None else stream_data
        
        # Extract text within parentheses (text strings in PDF operators: Tj, TJ, ')
        text_literals = re.findall(rb'\((.*?)\)', target_bytes)
        for lit in text_literals:
            try:
                extracted_fragments.append(lit.decode('latin-1', errors='ignore'))
            except Exception:
                pass

        # Also extract hex strings <...>
        hex_literals = re.findall(rb'<([0-9a-fA-F\s]{4,})>', target_bytes)
        for h in hex_literals:
            clean_hex = re.sub(rb'\s+', b'', h)
            if len(clean_hex) % 2 == 0:
                try:
                    extracted_fragments.append(bytes.fromhex(clean_hex.decode('ascii')).decode('latin-1', errors='ignore'))
                except Exception:
                    pass

    # 2. Extract parenthesized literals outside streams (e.g. document info dictionaries, uncompressed metadata)
    # Strip streams and xref table before scanning outside text to avoid false alarms from byte offsets
    outside_bytes = re.sub(rb'stream[\r\n]+.*?[\r\n]+endstream', b'', pdf_bytes, flags=re.DOTALL)
    outside_bytes = re.sub(rb'xref[\r\n]+.*?(?=trailer)', b'', outside_bytes, flags=re.DOTALL)
    
    outside_parens = re.findall(rb'\((.*?)\)', outside_bytes)
    for lit in outside_parens:
        try:
            extracted_fragments.append(lit.decode('latin-1', errors='ignore'))
        except Exception:
            pass

    return " ".join(extracted_fragments)

def merge_line_boxes(boxes: List[List[float]]) -> List[List[float]]:
    """Merges all bounding boxes of an entity that lie on the same horizontal line."""
    if not boxes:
        return []
    sorted_b = sorted(boxes, key=lambda b: (round(b[1] / 6.0) * 6.0, b[0]))
    merged: List[List[float]] = []
    for b in sorted_b:
        if not merged:
            merged.append(list(b))
            continue
        last = merged[-1]
        line_overlap = min(b[3], last[3]) - max(b[1], last[1])
        min_height = min(b[3] - b[1], last[3] - last[1])
        # If overlapping vertically by at least 35% of line height and within reasonable line gap (<= 35 pt)
        if (line_overlap > 0.35 * min_height or abs(b[1] - last[1]) < 6) and b[0] <= last[2] + 35:
            last[0] = min(last[0], b[0])
            last[1] = min(last[1], b[1])
            last[2] = max(last[2], b[2])
            last[3] = max(last[3], b[3])
        else:
            merged.append(list(b))
    return merged

def redact_pdf(
    input_pdf_path: Path | str,
    output_pdf_path: Path | str,
    spans: List[DetectedSpan],
    mask_style: str = "INDEXED",
    preserve_length: bool = False,
    hmac_key: bytes | None = None,
    blackout: bool = False
) -> Tuple[Path, bool, List[str]]:
    """
    Applies true, unrecoverable PDF redaction and multi-engine verification:
    1. Uses add_redact_annot() and apply_redactions() to permanently strip underlying text & glyphs.
    2. Strips all metadata, XML metadata streams, attachments, and annotations.
    3. Purges object streams and compacts with garbage=4.
    4. Dual verification gate:
       - Layer 1: PyMuPDF re-read of rendered pages.
       - Layer 2: Independent secondary stream decompressor & raw byte scanner.
       - Text normalization (NFKD + alphanumeric) to catch split/masked/kerned tokens.
    5. Refuses export and purges output file if any sensitive string is recoverable.
    """
    try:
        import pymupdf as fitz
    except ImportError:
        try:
            import fitz  # PyMuPDF
        except ImportError:
            raise ImportError("PyMuPDF is required for PDF redaction. Run: pip install pymupdf")

    import secrets
    import hmac
    import hashlib

    if hmac_key is None:
        hmac_key = secrets.token_bytes(32)

    in_path = Path(input_pdf_path)
    out_path = Path(output_pdf_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)

    active_spans = [s for s in spans if s.accepted]
    tag_map, _ = EntityLinker.cluster_entities(active_spans)

    doc = fitz.open(in_path)

    for page_idx in range(len(doc)):
        page = doc[page_idx]
        page_num = page_idx + 1
        page_spans = [s for s in active_spans if s.page_num == page_num or s.page_num is None]

        for span in page_spans:
            if mask_style == "INDEXED":
                replacement_tag = tag_map.get(span.id, f"[{span.category}]")
            elif mask_style == "BLOCK":
                replacement_tag = "█" * len(span.text) if preserve_length else "████"
            elif mask_style == "ASTERISK":
                replacement_tag = "*" * len(span.text) if preserve_length else "****"
            elif mask_style == "HASH":
                h = hmac.new(hmac_key, span.text.encode("utf-8"), hashlib.sha256).hexdigest()[:8]
                replacement_tag = f"<{span.category}_HMAC_{h}>"
            else:
                replacement_tag = f"[REDACTED: {span.category}]"

            is_blackout = (mask_style == "BLOCK") or (blackout is True)
            fill_color = (0, 0, 0) if is_blackout else (1, 1, 1)
            text_color = (1, 1, 1) if is_blackout else (0, 0, 0)

            def _get_optimal_fontsize(r, text_to_fit: str) -> float:
                if not text_to_fit:
                    return 8.0
                w = max(float(r.width) - 2.0, 6.0)
                h = max(float(r.height) - 1.0, 6.0)
                # Keep text on a single line with safe width factor
                max_w_fs = w / (max(len(text_to_fit), 1) * 0.55)
                max_h_fs = h * 0.72
                return max(min(min(max_w_fs, max_h_fs), 10.0), 5.0)

            boxes_to_redact = merge_line_boxes(span.bboxes or [])
            if not boxes_to_redact:
                quads = page.search_for(span.text)
                if not quads and "\n" in span.text:
                    for part in [p.strip() for p in span.text.splitlines() if p.strip()]:
                        quads.extend(page.search_for(part))
                boxes_to_redact = merge_line_boxes([list(q) for q in quads])

            for idx, b in enumerate(boxes_to_redact):
                rect = fitz.Rect(b[0], b[1], b[2], b[3])
                tag_text = replacement_tag if idx == 0 else ""
                fs = _get_optimal_fontsize(rect, tag_text)
                page.add_redact_annot(
                    rect,
                    text=tag_text,
                    fill=fill_color,
                    text_color=text_color,
                    fontsize=fs,
                    align=fitz.TEXT_ALIGN_CENTER
                )

        # Permanently excise glyphs and pixel streams
        page.apply_redactions(images=fitz.PDF_REDACT_IMAGE_PIXELS)

    # Clear document metadata and XML stream
    doc.set_metadata({})
    try:
        doc.del_xml_metadata()
    except Exception:
        pass

    # Purge embedded files / attachments
    try:
        if hasattr(doc, "embfile_count") and doc.embfile_count() > 0:
            for name in list(doc.embfile_names()):
                doc.embfile_del(name)
    except Exception:
        pass

    # Clear all annotations and interactive links
    for page in doc:
        for annot in list(page.annots()):
            page.delete_annot(annot)
        for link in list(page.get_links()):
            page.delete_link(link)

    # Save purged PDF with maximal garbage collection
    doc.save(
        out_path,
        garbage=4,
        deflate=True,
        clean=True
    )
    doc.close()

    # --- DUAL-ENGINE VERIFICATION GATE ---
    leaks: List[str] = []

    # Verification Layer 1: PyMuPDF Re-read
    verify_doc = fitz.open(out_path)
    primary_exported_text = " ".join(page.get_text("text") for page in verify_doc)
    verify_doc.close()

    primary_lower = primary_exported_text.lower()
    primary_normalized = normalize_text_for_audit(primary_exported_text)

    # Verification Layer 2: Independent Raw Stream Extraction
    with open(out_path, "rb") as pf:
        raw_pdf_bytes = pf.read()
    secondary_text = secondary_pdf_stream_extractor(raw_pdf_bytes)
    secondary_lower = secondary_text.lower()
    secondary_normalized = normalize_text_for_audit(secondary_text)

    rejected_terms: Set[str] = set()
    rejected_tokens: Set[str] = set()
    for s in spans:
        if not s.accepted or getattr(s, "rejected_by_user", False):
            val = s.text.strip().lower()
            if val:
                rejected_terms.add(val)
                for t in re.split(r"[\s,.-]+", val):
                    cleaned_t = t.strip(".,;:()[]{}\"'`").lower()
                    if len(cleaned_t) >= 2:
                        rejected_tokens.add(cleaned_t)

    unredacted_safe_tokens = {normalize_text_for_audit(s.text) for s in spans if not s.accepted and s.text.strip()}

    # Audit each sensitive span (full text and constituent tokens)
    for s in active_spans:
        raw_needle = s.text.strip()
        if len(raw_needle) < 2:
            continue
        needle_lower = raw_needle.lower()
        needle_norm = normalize_text_for_audit(raw_needle)

        # 1. Plain substring check in PyMuPDF extraction (word-boundary safe for word tokens)
        is_word_token = (re.match(r"^\w+$", needle_lower) is not None)
        needle_pat = r"\b" + re.escape(needle_lower) + r"\b" if is_word_token else re.escape(needle_lower)
        if re.search(needle_pat, primary_lower):
            leaks.append(f"{s.text} (found in primary page text)")
            continue

        # 2. Normalized check in PyMuPDF extraction
        if len(needle_norm) >= 4 and needle_norm in primary_normalized:
            if not any(needle_norm in safe_norm for safe_norm in unredacted_safe_tokens):
                leaks.append(f"{s.text} (found in normalized primary text)")
                continue

        # 3. Plain substring check in secondary stream extractor
        if re.search(needle_pat, secondary_lower):
            leaks.append(f"{s.text} (found in decompressed content streams)")
            continue

        # 4. Normalized check in secondary stream extractor
        if len(needle_norm) >= 4 and needle_norm in secondary_normalized:
            if not any(needle_norm in safe_norm for safe_norm in unredacted_safe_tokens):
                leaks.append(f"{s.text} (found in normalized content streams)")
                continue

        # 5. Constituent name token check (e.g. bare "Priya" or "Nair" from "Priya Nair")
        if s.category == "NAME":
            clean_name = re.sub(r"^(?:Dr\.?|Mr\.?|Mrs\.?|Ms\.?|Prof\.?)\s+", "", raw_needle, flags=re.IGNORECASE)
            tokens = [t.strip(".,") for t in re.split(r"\s+", clean_name) if len(t.strip(".,")) >= 3]
            for tok in tokens:
                tok_l = tok.lower()
                if tok_l in rejected_terms or tok_l in rejected_tokens or any(tok_l in safe_norm for safe_norm in unredacted_safe_tokens):
                    continue
                if tok_l not in COMMON_STOPWORDS and tok_l not in DISALLOWED_NAME_TOKENS and tok_l not in STREET_SUFFIXES:
                    # Look for standalone word leak (not part of an unredacted email/url)
                    tok_pattern = r"(?<![A-Za-z0-9._%+-@])" + re.escape(tok) + r"(?![@A-Za-z0-9_.-])"
                    if re.search(tok_pattern, primary_exported_text, flags=re.IGNORECASE):
                        leaks.append(f"Constituent token '{tok}' from approved entity '{s.text}' found in exported PDF")

    # 6. Autonomous rules scanner over exported PDF text
    # Verifies that:
    # (a) No approved sensitive entity is detected in the exported text
    # (b) No unapproved statutory national identifier (Aadhaar, PAN) remains in text
    CRITICAL_STATUTORY_SOURCES = {
        "rule:AadhaarRecognizer",
        "rule:PanCardRecognizer"
    }
    residual_detections = detect_by_rules(primary_exported_text)
    placeholder_pattern = re.compile(r"^(\[[A-Z0-9_]+_\d+\]|<[A-Z0-9_]+_HMAC_[a-f0-9]+>|\[(?:[A-Z0-9_]+|REDACTED[^\]]*)\]|█+|\*+)$")
    for r_span in residual_detections:
        val = r_span.text.strip()
        if placeholder_pattern.match(val):
            continue
        val_lower = val.lower()
        if (val_lower in rejected_terms or 
            val_lower in rejected_tokens or 
            val_lower in unredacted_safe_tokens or
            any(rt in val_lower or val_lower in rt for rt in rejected_terms)):
            continue

        is_approved_leak = any(val_lower == s.text.strip().lower() for s in active_spans)
        is_critical_id = (r_span.source in CRITICAL_STATUTORY_SOURCES)
        if not is_approved_leak and not is_critical_id:
            continue

        leaks.append(f"Residual {r_span.category} '{val}' detected in PDF by post-export scanner")

    unique_leaks = list(dict.fromkeys(leaks))
    if unique_leaks:
        # Refuse export by purging output file completely
        if out_path.exists():
            try:
                out_path.unlink()
            except Exception:
                pass
        return out_path, False, unique_leaks

    return out_path, True, []
