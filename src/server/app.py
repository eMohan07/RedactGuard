import sys
import warnings
warnings.filterwarnings("ignore", category=FutureWarning, module="fitz")
from pathlib import Path

# Ensure project root is in sys.path
PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import tempfile
import uuid
import json
import shutil
from typing import List, Dict, Any, Optional
from fastapi import FastAPI, File, UploadFile, HTTPException, Form
from fastapi.responses import HTMLResponse, FileResponse, JSONResponse, PlainTextResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from config import ensure_directories
from src.ingestion.text_loader import load_text_file
from src.ingestion.pdf_loader import load_pdf_file, map_spans_to_word_boxes, ScannedPDFError, EmptyDocumentError
from src.detection.hybrid_detector import HybridDetector
from src.detection.schemas import DetectedSpan, DocumentContent
from src.detection.entity_linker import EntityLinker
from src.detection.learning_store import LearningStore
from src.detection.privacy_advisor import PrivacyAdvisor, PrivacyWarning
from src.redaction.text_redactor import redact_text_with_placeholders, verify_redacted_text, clean_and_align_redacted_text
from src.redaction.pdf_redactor import redact_pdf
from src.summarizer.safe_summary import SafeSummarizer, format_executive_summary_file

app = FastAPI(title="Offline Document Sanitizer & Redactor")
config = ensure_directories()
learning_store = LearningStore()
detector = HybridDetector(learning_store=learning_store)

SESSIONS_DIR = PROJECT_ROOT / "data" / "sessions"
SESSIONS_DIR.mkdir(parents=True, exist_ok=True)

def load_session_from_disk(session_id: str) -> Optional[Dict[str, Any]]:
    sess_file = SESSIONS_DIR / f"{session_id}.json"
    if not sess_file.exists():
        return None
    try:
        raw = json.loads(sess_file.read_text(encoding="utf-8"))
        file_type = raw.get("file_type", "txt")
        tmp_path = None
        if file_type == "pdf":
            tmp_path_str = raw.get("tmp_path")
            if tmp_path_str and Path(tmp_path_str).exists():
                tmp_path = Path(tmp_path_str)
            elif (config.UPLOAD_DIR / f"{session_id}.pdf").exists():
                tmp_path = config.UPLOAD_DIR / f"{session_id}.pdf"
            else:
                for p in sorted(config.UPLOAD_DIR.glob("*.pdf"), key=lambda x: x.stat().st_mtime, reverse=True):
                    try:
                        import fitz
                        d = fitz.open(p)
                        if len(d) > 0 and d[0].get_text("text")[:60] in raw.get("full_text", ""):
                            tmp_path = p
                            break
                    except Exception:
                        pass
                        
        if file_type == "pdf" and tmp_path and tmp_path.exists():
            doc_data = load_pdf_file(tmp_path)
        else:
            doc_data = DocumentContent(
                filename=raw.get("filename", "document.txt"),
                file_type=file_type,
                full_text=raw.get("full_text", ""),
                pages=[raw.get("full_text", "")],
                word_boxes=[],
                spans=[]
            )
        doc_data.filename = raw.get("filename", "document.txt")
        
        spans = []
        for s in raw.get("spans", []):
            try:
                spans.append(DetectedSpan(**s))
            except Exception:
                pass
        if doc_data.file_type == "pdf" and doc_data.word_boxes:
            map_spans_to_word_boxes(spans, doc_data.word_boxes)
            
        return {
            "doc_data": doc_data,
            "spans": spans,
            "warnings": raw.get("warnings", []),
            "tmp_path": tmp_path,
            "tag_map": raw.get("tag_map", {}),
            "ambiguity_flags": raw.get("ambiguity_flags", []),
            "summary": raw.get("summary")
        }
    except Exception as e:
        print(f"Error loading session {session_id} from disk: {e}")
        return None

def save_session_to_disk(session_id: str, data: Dict[str, Any]) -> None:
    try:
        SESSIONS_DIR.mkdir(parents=True, exist_ok=True)
        sess_file = SESSIONS_DIR / f"{session_id}.json"
        doc_data = data.get("doc_data")
        payload = {
            "session_id": session_id,
            "filename": doc_data.filename if doc_data else "document",
            "file_type": doc_data.file_type if doc_data else "txt",
            "full_text": doc_data.full_text if doc_data else "",
            "tmp_path": str(data["tmp_path"].resolve()) if data.get("tmp_path") else None,
            "spans": [s.model_dump() if hasattr(s, "model_dump") else s for s in data.get("spans", [])],
            "warnings": [w.__dict__ if hasattr(w, "__dict__") else w for w in data.get("warnings", [])],
            "tag_map": data.get("tag_map", {}),
            "ambiguity_flags": data.get("ambiguity_flags", []),
            "summary": data.get("summary")
        }
        sess_file.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    except Exception as e:
        print(f"Error saving session {session_id} to disk: {e}")

class SessionStore(dict):
    def get(self, key, default=None):
        if dict.__contains__(self, key):
            return dict.__getitem__(self, key)
        loaded = load_session_from_disk(key)
        if loaded:
            self[key] = loaded
            return loaded
        return default

    def __getitem__(self, key):
        val = self.get(key)
        if val is None:
            raise KeyError(key)
        return val

    def __contains__(self, key):
        if dict.__contains__(self, key):
            return True
        return (SESSIONS_DIR / f"{key}.json").exists()

sessions: Dict[str, Dict[str, Any]] = SessionStore()

STATIC_DIR = Path(__file__).resolve().parent / "static"
STATIC_DIR.mkdir(parents=True, exist_ok=True)
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

@app.get("/favicon.ico", include_in_schema=False)
async def get_favicon():
    fav_file = STATIC_DIR / "favicon.png"
    if fav_file.exists():
        return FileResponse(fav_file, media_type="image/png")
    return Response(status_code=204)

@app.get("/", response_class=HTMLResponse)
async def serve_index():
    index_file = STATIC_DIR / "index.html"
    if not index_file.exists():
        return HTMLResponse("<h3>Loading interface...</h3>", status_code=200)
    return HTMLResponse(content=index_file.read_text(encoding="utf-8"))

def _cleanup_inactive_temp_files(max_age_seconds: int = 1800) -> None:
    """Cleanup expired temp files while preserving files referenced by active sessions."""
    active_paths = set()
    for s in sessions.values():
        tp = s.get("tmp_path")
        if tp:
            try:
                active_paths.add(Path(tp).resolve())
            except Exception:
                pass
    if SESSIONS_DIR.exists():
        for sf in SESSIONS_DIR.glob("*.json"):
            try:
                raw = json.loads(sf.read_text(encoding="utf-8"))
                tp = raw.get("tmp_path")
                if tp:
                    active_paths.add(Path(tp).resolve())
                sess_pdf = config.UPLOAD_DIR / f"{sf.stem}.pdf"
                if sess_pdf.exists():
                    active_paths.add(sess_pdf.resolve())
            except Exception:
                pass
    import time
    now = time.time()
    for d in (config.UPLOAD_DIR, config.OUTPUT_DIR):
        if not d.exists():
            continue
        for f in d.iterdir():
            if not f.is_file():
                continue
            try:
                if f.resolve() in active_paths:
                    continue
                if (now - f.stat().st_mtime) > max_age_seconds:
                    f.unlink()
            except Exception:
                pass

@app.post("/api/upload")
async def upload_document(file: UploadFile = File(...), use_slm: bool = Form(False)):
    # Auto-cleanup files older than 30 mins (excluding active sessions)
    _cleanup_inactive_temp_files(max_age_seconds=1800)
    suffix = Path(file.filename).suffix.lower()
    if suffix not in [".txt", ".pdf"]:
        raise HTTPException(status_code=400, detail="Only .txt and text-based .pdf files are supported.")

    with tempfile.NamedTemporaryFile(dir=config.UPLOAD_DIR, delete=False, suffix=suffix) as tmp:
        while True:
            chunk = await file.read(1024 * 1024)
            if not chunk:
                break
            tmp.write(chunk)
        tmp_path = Path(tmp.name)

    try:
        if suffix == ".pdf":
            doc_data = load_pdf_file(tmp_path)
        else:
            doc_data = load_text_file(tmp_path)
        doc_data.filename = file.filename

        # Detect PII (GLiNER + Presidio + Validators + Learning)
        spans = detector.detect(doc_data.full_text, use_slm=use_slm)

        # Map spans to exact word bounding boxes and page numbers for PDFs
        if doc_data.file_type == "pdf" and doc_data.word_boxes:
            map_spans_to_word_boxes(spans, doc_data.word_boxes)

        # Review Gating: auto-accept high confidence (>= 0.85); leave low/medium confidence pending review
        text_max_conf = {}
        for s in spans:
            key = (s.text.strip().lower(), s.category)
            text_max_conf[key] = max(text_max_conf.get(key, 0.0), s.confidence)
        for s in spans:
            key = (s.text.strip().lower(), s.category)
            s.confidence = text_max_conf[key]
            if s.source == "manual":
                s.accepted = True
            else:
                s.accepted = (s.confidence >= 0.85)

        # Quasi-identifier scan
        warnings = PrivacyAdvisor.scan_warnings(doc_data.full_text)

        # Entity clustering and name ambiguity detection
        tag_map, ambiguity_flags = EntityLinker.cluster_entities([s for s in spans if s.accepted])

        session_id = str(uuid.uuid4())
        if suffix == ".pdf":
            permanent_pdf = config.UPLOAD_DIR / f"{session_id}.pdf"
            try:
                shutil.copyfile(tmp_path, permanent_pdf)
                tmp_path = permanent_pdf
            except Exception:
                pass

        sess_data = {
            "doc_data": doc_data,
            "spans": spans,
            "warnings": warnings,
            "tmp_path": tmp_path,
            "tag_map": tag_map,
            "ambiguity_flags": ambiguity_flags,
            "summary": None
        }
        sessions[session_id] = sess_data
        save_session_to_disk(session_id, sess_data)

        return {
            "session_id": session_id,
            "filename": doc_data.filename,
            "file_type": doc_data.file_type,
            "full_text": doc_data.full_text,
            "spans": [s.model_dump() for s in spans],
            "warnings": [w.__dict__ for w in warnings],
            "tag_map": tag_map,
            "ambiguity_flags": ambiguity_flags,
            "learning_stats": learning_store.get_stats()
        }

    except ScannedPDFError as e:
        raise HTTPException(status_code=422, detail=f"Scanned PDF Not Supported: {str(e)}")
    except EmptyDocumentError as e:
        raise HTTPException(status_code=422, detail=f"Empty Document: {str(e)}")
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Error reading file: {str(e)}")

class DirectTextRequest(BaseModel):
    text: str
    filename: Optional[str] = "custom_input.txt"
    use_slm: bool = False

@app.get("/api/presets")
async def get_presets():
    benchmark_dir = PROJECT_ROOT / "data" / "benchmark"
    unseen_dir = benchmark_dir / "unseen_manual_docs"
    presets = []
    preset_files = [
        ("📋 Unseen: Mutual NDA (Legal & Entities)", unseen_dir / "unseen_01_public_nda.txt", "unseen_01_public_nda.txt"),
        ("📋 Unseen: Clinical Discharge (Medical PII)", unseen_dir / "unseen_02_clinical_discharge.txt", "unseen_02_clinical_discharge.txt"),
        ("📋 Unseen: IT Security Incident Log (IP & Accounts)", unseen_dir / "unseen_03_it_incident_log.txt", "unseen_03_it_incident_log.txt"),
        ("📋 Unseen: Academic Transcript (Student PII)", unseen_dir / "unseen_04_academic_transcript.txt", "unseen_04_academic_transcript.txt"),
        ("📋 Unseen: Corporate HR Grievance", unseen_dir / "unseen_05_corporate_grievance.txt", "unseen_05_corporate_grievance.txt"),
        ("Meeting Notes (Name Variants & Obfuscation)", benchmark_dir / "doc_01_meeting_notes.txt", "doc_01_meeting_notes.txt"),
        ("Patient Clinical Intake (Aadhaar & Vitals)", benchmark_dir / "doc_02_medical_intake.txt", "doc_02_medical_intake.txt"),
        ("Vendor Invoice (PAN & Account Numbers)", benchmark_dir / "doc_03_vendor_invoice.txt", "doc_03_vendor_invoice.txt"),
        ("Executive Profile (Quasi-Identifier Risk)", benchmark_dir / "doc_12_executive_bio.txt", "doc_12_executive_bio.txt"),
        ("HR Incident Report (Ambiguous Surnames)", benchmark_dir / "doc_08_hr_incident.txt", "doc_08_hr_incident.txt"),
        ("Customer Support Desk (Landline & Addresses)", benchmark_dir / "doc_11_landline_inquiry.txt", "doc_11_landline_inquiry.txt"),
    ]
    for label, fpath, fname in preset_files:
        if fpath.exists():
            presets.append({
                "label": label,
                "filename": fname,
                "text": fpath.read_text(encoding="utf-8")
            })
    return {"presets": presets}

@app.post("/api/analyze_text")
async def analyze_direct_text(req: DirectTextRequest):
    # Auto-cleanup temporary files older than 30 mins
    LearningStore.cleanup_old_files([config.UPLOAD_DIR, config.OUTPUT_DIR], max_age_seconds=1800)
    if not req.text.strip():
        raise HTTPException(status_code=400, detail="Text cannot be empty.")
        
    from src.detection.schemas import DocumentContent
    doc_data = DocumentContent(
        filename=req.filename or "input.txt",
        file_type="txt",
        full_text=req.text,
        pages=[req.text],
        word_boxes=[],
        spans=[]
    )
    
    spans = detector.detect(doc_data.full_text, use_slm=req.use_slm)
    # Human-in-the-loop review gating for written text:
    # All candidate entities require human verification (approved -> PII, rejected -> excluded)
    for s in spans:
        s.accepted = False
        s.rejected_by_user = False
    warnings = PrivacyAdvisor.scan_warnings(doc_data.full_text)
    tag_map, ambiguity_flags = EntityLinker.cluster_entities(spans)
    
    session_id = str(uuid.uuid4())
    sess_data = {
        "doc_data": doc_data,
        "spans": spans,
        "warnings": warnings,
        "tmp_path": None,
        "tag_map": tag_map,
        "ambiguity_flags": ambiguity_flags,
        "summary": None
    }
    sessions[session_id] = sess_data
    save_session_to_disk(session_id, sess_data)
    
    return {
        "session_id": session_id,
        "filename": doc_data.filename,
        "file_type": doc_data.file_type,
        "full_text": doc_data.full_text,
        "spans": [s.model_dump() for s in spans],
        "warnings": [w.__dict__ for w in warnings],
        "tag_map": tag_map,
        "ambiguity_flags": ambiguity_flags,
        "learning_stats": learning_store.get_stats()
    }

@app.get("/api/system_status")
async def get_system_status():
    return {
        "gliner_available": detector.gliner_detector.is_available(),
        "slm_available": detector.slm_client.is_available(),
        "learning_stats": learning_store.get_stats()
    }

class ListUpdateRequest(BaseModel):
    term: str
    category: Optional[str] = "NAME"

@app.post("/api/learning/allowlist")
async def add_to_allowlist(req: ListUpdateRequest):
    learning_store.record_correction(req.term, req.category or "NAME", action="reject")
    return {"status": "ok", "stats": learning_store.get_stats()}

@app.post("/api/learning/denylist")
async def add_to_denylist(req: ListUpdateRequest):
    learning_store.record_correction(req.term, req.category or "NAME", action="manual_add")
    return {"status": "ok", "stats": learning_store.get_stats()}

@app.get("/api/learning/lists")
async def get_learning_lists():
    return {
        "allowlist": list(learning_store.suppressed),
        "denylist": learning_store.remembered,
        "stats": learning_store.get_stats()
    }

class UpdateSpanRequest(BaseModel):
    session_id: str
    span_id: str
    accepted: bool
    category: Optional[str] = None
    rejected_by_user: Optional[bool] = None

@app.post("/api/spans/update")
async def update_span(req: UpdateSpanRequest):
    sess = sessions.get(req.session_id)
    if not sess:
        raise HTTPException(status_code=404, detail="Session not found")

    target_span = next((s for s in sess["spans"] if s.id == req.span_id), None)
    if not target_span:
        raise HTTPException(status_code=404, detail="Span not found")

    target_span.accepted = req.accepted
    if req.rejected_by_user is not None:
        target_span.rejected_by_user = req.rejected_by_user
    else:
        target_span.rejected_by_user = not req.accepted

    if req.category:
        target_span.category = req.category

    # Active learning feedback logging
    action = "approve" if req.accepted else "reject"
    learning_store.record_correction(
        target_span.text, 
        target_span.category, 
        action=action, 
        filename=sess["doc_data"].filename
    )

    # Synchronize all identical text occurrences across the document
    for s in sess["spans"]:
        if s.id != target_span.id and s.text.strip().lower() == target_span.text.strip().lower():
            s.accepted = req.accepted
            s.rejected_by_user = target_span.rejected_by_user
            if req.category:
                s.category = req.category
            learning_store.record_correction(s.text, s.category, action=action, filename=sess["doc_data"].filename)

    # Linked name variants move together only if they share the exact same entity tag
    if target_span.category == "NAME":
        target_tag = sess.get("tag_map", {}).get(target_span.id)
        ambig_ids = {a["span_id"] for a in sess.get("ambiguity_flags", [])}
        for s in sess["spans"]:
            if s.category == "NAME" and s.id != target_span.id:
                s_tag = sess.get("tag_map", {}).get(s.id)
                # Distinct entities with different ID references must NEVER override each other
                if target_tag and s_tag and target_tag != s_tag:
                    continue
                if target_span.id not in ambig_ids and s.id not in ambig_ids:
                    if EntityLinker.are_name_variants(target_span.text, s.text):
                        s.accepted = req.accepted
                        s.rejected_by_user = target_span.rejected_by_user
                        learning_store.record_correction(s.text, s.category, action=action, filename=sess["doc_data"].filename)

    if sess["doc_data"].file_type == "pdf" and sess["doc_data"].word_boxes:
        map_spans_to_word_boxes(sess["spans"], sess["doc_data"].word_boxes)

    tag_map, ambiguity_flags = EntityLinker.cluster_entities([s for s in sess["spans"] if s.accepted])
    sess["tag_map"] = tag_map
    sess["ambiguity_flags"] = ambiguity_flags
    save_session_to_disk(req.session_id, sess)

    return {
        "spans": [s.model_dump() for s in sess["spans"]],
        "tag_map": tag_map,
        "ambiguity_flags": ambiguity_flags,
        "learning_stats": learning_store.get_stats()
    }

class AddSpanRequest(BaseModel):
    session_id: str
    text: str
    category: str = "NAME"
    start_char: Optional[int] = None
    end_char: Optional[int] = None

@app.post("/api/spans/add")
async def add_manual_span(req: AddSpanRequest):
    sess = sessions.get(req.session_id)
    if not sess:
        raise HTTPException(status_code=404, detail="Session not found")

    full_text = sess["doc_data"].full_text
    raw_term = req.text.strip()
    if not raw_term:
        raise HTTPException(status_code=400, detail="Text cannot be empty")

    import re
    clean_category = (req.category or "NAME").strip().upper() or "NAME"

    # Clean surrounding quotes, brackets, and trailing colons/commas
    search_term = re.sub(r'^[«"\'`“”‘’\(\[\{]+|[»"\'`“”‘’\)\]\}]+$', '', raw_term).rstrip(':,;')
    if search_term.endswith('.') and not re.match(r'^[A-Za-z]\.$|^(?:Mr|Mrs|Ms|Dr|Prof)\.$', search_term, re.IGNORECASE):
        search_term = search_term[:-1].strip()
    if not search_term:
        search_term = raw_term

    # 1. Find all occurrences using robust boundary detection
    prefix = r"\b" if re.match(r"^\w", search_term) else r"(?<!\w)"
    suffix = r"\b" if re.search(r"\w$", search_term) else r"(?!\w)"
    pattern = re.compile(prefix + re.escape(search_term) + suffix, re.IGNORECASE)
    matches_found = list(pattern.finditer(full_text))

    # Fallback 1: whitespace-flexible match (handles collapsed newlines/spaces from browser selection)
    if not matches_found and any(c.isspace() for c in search_term):
        parts = [re.escape(p) for p in search_term.split() if p]
        if parts:
            ws_pattern = re.compile(prefix + r"\s+".join(parts) + suffix, re.IGNORECASE)
            matches_found = list(ws_pattern.finditer(full_text))

    # Fallback 2: exact literal substring search if boundary search yielded no matches
    if not matches_found:
        idx = 0
        term_lower = search_term.lower()
        full_lower = full_text.lower()
        while True:
            pos = full_lower.find(term_lower, idx)
            if pos == -1:
                break
            m_val = full_text[pos:pos + len(search_term)]
            class SubstringMatch:
                def __init__(self, start_pos, val):
                    self._start = start_pos
                    self._val = val
                def start(self): return self._start
                def end(self): return self._start + len(self._val)
                def group(self, _=0): return self._val
            matches_found.append(SubstringMatch(pos, m_val))
            idx = pos + len(search_term)

    if not matches_found and (req.start_char is None or req.end_char is None):
        raise HTTPException(status_code=400, detail="Text phrase not found in document text")

    # Add all matching spans across the entire document, overriding overlapping auto-detected categories
    for match in matches_found:
        m_start = match.start()
        m_end = match.end()
        m_val = match.group(0)

        existing = next((s for s in sess["spans"] if s.start_char == m_start and s.end_char == m_end), None)
        if existing:
            existing.accepted = True
            existing.rejected_by_user = False
            existing.category = clean_category
            existing.source = "manual"
            existing.confidence = 1.0
        else:
            sess["spans"] = [
                s for s in sess["spans"]
                if (s.end_char <= m_start or s.start_char >= m_end)
            ]
            new_span = DetectedSpan(
                id=str(uuid.uuid4())[:8],
                text=m_val,
                category=clean_category,
                start_char=m_start,
                end_char=m_end,
                source="manual",
                confidence=1.0,
                accepted=True,
                rejected_by_user=False
            )
            sess["spans"].append(new_span)

    # If explicit coordinates provided and not covered by regex search
    if req.start_char is not None and req.end_char is not None:
        explicit_exist = next((s for s in sess["spans"] if s.start_char == req.start_char and s.end_char == req.end_char), None)
        if not explicit_exist:
            sess["spans"] = [
                s for s in sess["spans"]
                if (s.end_char <= req.start_char or s.start_char >= req.end_char)
            ]
            sess["spans"].append(DetectedSpan(
                id=str(uuid.uuid4())[:8],
                text=req.text,
                category=clean_category,
                start_char=req.start_char,
                end_char=req.end_char,
                source="manual",
                confidence=1.0,
                accepted=True,
                rejected_by_user=False
            ))

    # 2. Automatically identify and select other related similar name variants in the document!
    if clean_category == "NAME":
        for s in sess["spans"]:
            if s.category == "NAME" and not s.accepted and not getattr(s, "rejected_by_user", False):
                if EntityLinker.are_name_variants(search_term, s.text):
                    s.accepted = True

    sess["spans"].sort(key=lambda s: s.start_char)
    if sess["doc_data"].file_type == "pdf" and sess["doc_data"].word_boxes:
        map_spans_to_word_boxes(sess["spans"], sess["doc_data"].word_boxes)
    learning_store.record_correction(
        search_term, 
        clean_category, 
        action="manual_add", 
        filename=sess["doc_data"].filename
    )
    tag_map, ambiguity_flags = EntityLinker.cluster_entities([s for s in sess["spans"] if s.accepted])
    sess["tag_map"] = tag_map
    sess["ambiguity_flags"] = ambiguity_flags
    save_session_to_disk(req.session_id, sess)

    return {
        "spans": [s.model_dump() for s in sess["spans"]],
        "tag_map": tag_map,
        "ambiguity_flags": ambiguity_flags,
        "learning_stats": learning_store.get_stats()
    }



class RedactSimilarRequest(BaseModel):
    session_id: str
    text: str
    category: str

@app.post("/api/spans/redact_similar")
async def redact_similar(req: RedactSimilarRequest):
    sess = sessions.get(req.session_id)
    if not sess:
        raise HTTPException(status_code=404, detail="Session not found")

    import re
    full_text = sess["doc_data"].full_text
    raw_term = req.text.strip()
    search_term = re.sub(r'^[«"\'`“”‘’\(\[\{]+|[»"\'`“”‘’\)\]\}]+$', '', raw_term).rstrip(':,;')
    if search_term.endswith('.') and not re.match(r'^[A-Za-z]\.$|^(?:Mr|Mrs|Ms|Dr|Prof)\.$', search_term, re.IGNORECASE):
        search_term = search_term[:-1].strip()
    if not search_term:
        search_term = raw_term

    clean_category = (req.category or "NAME").strip().upper() or "NAME"
    prefix = r"\b" if re.match(r"^\w", search_term) else r"(?<!\w)"
    suffix = r"\b" if re.search(r"\w$", search_term) else r"(?!\w)"
    pattern = re.compile(prefix + re.escape(search_term) + suffix, re.IGNORECASE)
    matches_found = list(pattern.finditer(full_text))

    if not matches_found and any(c.isspace() for c in search_term):
        parts = [re.escape(p) for p in search_term.split() if p]
        if parts:
            ws_pattern = re.compile(prefix + r"\s+".join(parts) + suffix, re.IGNORECASE)
            matches_found = list(ws_pattern.finditer(full_text))

    if not matches_found:
        idx = 0
        term_lower = search_term.lower()
        full_lower = full_text.lower()
        while True:
            pos = full_lower.find(term_lower, idx)
            if pos == -1:
                break
            m_val = full_text[pos:pos + len(search_term)]
            class SubstringMatch:
                def __init__(self, start_pos, val):
                    self._start = start_pos
                    self._val = val
                def start(self): return self._start
                def end(self): return self._start + len(self._val)
                def group(self, _=0): return self._val
            matches_found.append(SubstringMatch(pos, m_val))
            idx = pos + len(search_term)

    for match in matches_found:
        m_start = match.start()
        m_end = match.end()
        m_val = match.group(0)

        existing = next((s for s in sess["spans"] if s.start_char == m_start and s.end_char == m_end), None)
        if existing:
            existing.accepted = True
            existing.rejected_by_user = False
            existing.category = clean_category
            existing.source = "similar"
            existing.confidence = 1.0
        else:
            sess["spans"] = [
                s for s in sess["spans"]
                if (s.end_char <= m_start or s.start_char >= m_end)
            ]
            new_span = DetectedSpan(
                id=str(uuid.uuid4())[:8],
                text=m_val,
                category=clean_category,
                start_char=m_start,
                end_char=m_end,
                source="similar",
                confidence=1.0,
                accepted=True,
                rejected_by_user=False
            )
            sess["spans"].append(new_span)

    sess["spans"].sort(key=lambda s: s.start_char)
    if sess["doc_data"].file_type == "pdf" and sess["doc_data"].word_boxes:
        map_spans_to_word_boxes(sess["spans"], sess["doc_data"].word_boxes)
    learning_store.record_correction(req.text, clean_category, action="approve", filename=sess["doc_data"].filename)
    tag_map, ambiguity_flags = EntityLinker.cluster_entities([s for s in sess["spans"] if s.accepted])
    sess["tag_map"] = tag_map
    sess["ambiguity_flags"] = ambiguity_flags
    save_session_to_disk(req.session_id, sess)

    return {
        "spans": [s.model_dump() for s in sess["spans"]],
        "tag_map": tag_map,
        "ambiguity_flags": ambiguity_flags,
        "learning_stats": learning_store.get_stats()
    }

class GeneralizeRequest(BaseModel):
    session_id: str
    warning_id: str

@app.post("/api/generalize")
async def apply_generalization(req: GeneralizeRequest):
    sess = sessions.get(req.session_id)
    if not sess:
        raise HTTPException(status_code=404, detail="Session not found")

    warning = next((w for w in sess["warnings"] if w.id == req.warning_id), None)
    if not warning:
        raise HTTPException(status_code=404, detail="Warning not found")

    new_text = PrivacyAdvisor.apply_generalization(sess["doc_data"].full_text, warning)
    sess["doc_data"].full_text = new_text
    sess["warnings"] = PrivacyAdvisor.scan_warnings(new_text)

    # Preserve previous user approvals and manual additions across generalization
    prev_accepted_texts = {s.text.strip(): s.accepted for s in sess["spans"]}
    prev_manual_spans = [s for s in sess["spans"] if s.source in ("manual", "similar")]

    new_spans = detector.detect(new_text, use_slm=False)
    for s in new_spans:
        if s.text.strip() in prev_accepted_texts:
            s.accepted = prev_accepted_texts[s.text.strip()]
        else:
            s.accepted = (s.confidence >= 0.85)

    for ms in prev_manual_spans:
        if ms.text in new_text:
            idx = new_text.find(ms.text)
            if not any(s.start_char == idx and s.end_char == idx + len(ms.text) for s in new_spans):
                new_spans.append(DetectedSpan(
                    id=ms.id,
                    text=ms.text,
                    category=ms.category,
                    start_char=idx,
                    end_char=idx + len(ms.text),
                    source=ms.source,
                    confidence=ms.confidence,
                    accepted=ms.accepted
                ))

    new_spans.sort(key=lambda s: s.start_char)
    sess["spans"] = new_spans
    tag_map, ambiguity_flags = EntityLinker.cluster_entities([s for s in sess["spans"] if s.accepted])
    sess["tag_map"] = tag_map
    sess["ambiguity_flags"] = ambiguity_flags
    save_session_to_disk(req.session_id, sess)

    return {
        "full_text": new_text,
        "warnings": [w.__dict__ for w in sess["warnings"]],
        "spans": [s.model_dump() for s in sess["spans"]],
        "tag_map": tag_map,
        "ambiguity_flags": ambiguity_flags
    }

class SummarizeRequest(BaseModel):
    session_id: str
    model: str = "llama3.2:1b"
    mask_style: Optional[str] = "INDEXED"
    preserve_length: Optional[bool] = False

@app.post("/api/summarize")
async def generate_summary(req: SummarizeRequest):
    sess = sessions.get(req.session_id)
    if not sess:
        raise HTTPException(status_code=404, detail="Session not found")

    mask_style = req.mask_style or "INDEXED"
    preserve_length = req.preserve_length or False

    # Structural guarantee: summarizer receives ONLY redacted text in user-chosen masking format
    redacted_text, _ = redact_text_with_placeholders(
        sess["doc_data"].full_text, 
        sess["spans"], 
        mask_style=mask_style,
        preserve_length=preserve_length
    )
    
    summarizer = SafeSummarizer(model=req.model)
    raw_summary, engine = summarizer.summarize_redacted_only(redacted_text)
    
    # Pass user-suppressed and rejected terms so audit never re-flags rejected entities
    suppressed = set(learning_store.suppressed)
    for s in sess["spans"]:
        if not s.accepted or getattr(s, "rejected_by_user", False):
            suppressed.add(s.text.strip().lower())

    # Audit summary against all removed PII
    purged_summary, caught_leaks = summarizer.audit_summary_leaks(
        raw_summary, sess["spans"], suppressed_terms=suppressed
    )

    # Also scan summary for quasi-identifiers
    summary_warnings = PrivacyAdvisor.scan_warnings(purged_summary)

    sess["summary"] = purged_summary
    sess["summary_mask_style"] = mask_style

    approved_spans = [s for s in sess["spans"] if s.accepted and not getattr(s, "rejected_by_user", False)]
    category_counts: Dict[str, int] = {}
    for s in approved_spans:
        category_counts[s.category] = category_counts.get(s.category, 0) + 1

    return {
        "summary": purged_summary,
        "engine": engine,
        "mask_style": mask_style,
        "caught_leaks": caught_leaks,
        "total_masked_count": len(approved_spans),
        "category_counts": category_counts,
        "summary_warnings": [w.__dict__ for w in summary_warnings]
    }

@app.get("/api/export_summary/{session_id}")
async def export_summary_file(session_id: str, mask_style: str = "INDEXED", preserve_length: bool = False):
    sess = sessions.get(session_id)
    if not sess:
        raise HTTPException(status_code=404, detail="Session not found")
    
    # Always regenerate and run leak audit to guarantee freshness and safety
    redacted_text, _ = redact_text_with_placeholders(
        sess["doc_data"].full_text, 
        sess["spans"], 
        mask_style=mask_style,
        preserve_length=preserve_length
    )
    summarizer = SafeSummarizer()
    raw_summary, _ = summarizer.summarize_redacted_only(redacted_text)

    suppressed = set(learning_store.suppressed)
    for s in sess["spans"]:
        if not s.accepted or getattr(s, "rejected_by_user", False):
            suppressed.add(s.text.strip().lower())

    purged_summary, _ = summarizer.audit_summary_leaks(
        raw_summary, sess["spans"], suppressed_terms=suppressed
    )
    sess["summary"] = purged_summary
    sess["summary_mask_style"] = mask_style

    formatted_summary = format_executive_summary_file(
        purged_summary, 
        filename=sess["doc_data"].filename, 
        mask_style=mask_style
    )

    clean_stem = Path(sess["doc_data"].filename).stem
    filename = f"summary_{mask_style.lower()}_{clean_stem}.txt"
    return PlainTextResponse(
        content=formatted_summary,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'}
    )

class BatchUpdateRequest(BaseModel):
    session_id: str
    accepted: bool
    category: Optional[str] = None

@app.post("/api/spans/batch_update")
async def batch_update_spans(req: BatchUpdateRequest):
    sess = sessions.get(req.session_id)
    if not sess:
        raise HTTPException(status_code=404, detail="Session not found")

    for s in sess["spans"]:
        if req.category is None or s.category == req.category:
            s.accepted = req.accepted
            s.rejected_by_user = not req.accepted

    if sess["doc_data"].file_type == "pdf" and sess["doc_data"].word_boxes:
        map_spans_to_word_boxes(sess["spans"], sess["doc_data"].word_boxes)

    tag_map, ambiguity_flags = EntityLinker.cluster_entities([s for s in sess["spans"] if s.accepted])
    sess["tag_map"] = tag_map
    sess["ambiguity_flags"] = ambiguity_flags
    save_session_to_disk(req.session_id, sess)

    return {
        "spans": [s.model_dump() for s in sess["spans"]],
        "tag_map": tag_map,
        "ambiguity_flags": ambiguity_flags,
        "learning_stats": learning_store.get_stats()
    }

@app.delete("/api/learning")
async def purge_learning_data():
    success = learning_store.purge_all()
    return {
        "status": "success" if success else "error",
        "message": "All stored learning data and corrections securely wiped.",
        "stats": learning_store.get_stats()
    }

class SessionSyncRequest(BaseModel):
    session_id: str
    filename: Optional[str] = "document.pdf"
    file_type: Optional[str] = "pdf"
    full_text: Optional[str] = ""
    spans: Optional[List[Dict[str, Any]]] = None
    tag_map: Optional[Dict[str, str]] = None
    ambiguity_flags: Optional[List[Dict[str, Any]]] = None

@app.post("/api/session/sync")
async def sync_session(req: SessionSyncRequest):
    file_type = req.file_type or ("pdf" if (req.filename and req.filename.endswith(".pdf")) else "txt")
    full_text = req.full_text or ""
    tmp_path = None
    if file_type == "pdf":
        candidate = config.UPLOAD_DIR / f"{req.session_id}.pdf"
        if candidate.exists():
            tmp_path = candidate
        else:
            for p in sorted(config.UPLOAD_DIR.glob("*.pdf"), key=lambda x: x.stat().st_mtime, reverse=True):
                try:
                    import fitz
                    d = fitz.open(p)
                    if len(d) > 0 and d[0].get_text("text")[:60] in full_text:
                        tmp_path = p
                        break
                except Exception:
                    pass

    if file_type == "pdf" and tmp_path and tmp_path.exists():
        doc_data = load_pdf_file(tmp_path)
    else:
        doc_data = DocumentContent(
            filename=req.filename or "document.txt",
            file_type=file_type,
            full_text=full_text,
            pages=[full_text],
            word_boxes=[],
            spans=[]
        )
    doc_data.filename = req.filename or "document.txt"

    raw_spans = req.spans or []
    spans = []
    for s in raw_spans:
        try:
            spans.append(DetectedSpan(**s))
        except Exception:
            pass

    if doc_data.file_type == "pdf" and doc_data.word_boxes:
        map_spans_to_word_boxes(spans, doc_data.word_boxes)

    tag_map = req.tag_map or {}
    ambiguity_flags = req.ambiguity_flags or []
    if not tag_map:
        tag_map, ambiguity_flags = EntityLinker.cluster_entities([s for s in spans if s.accepted])

    sess_obj = {
        "doc_data": doc_data,
        "spans": spans,
        "warnings": [],
        "tmp_path": tmp_path,
        "tag_map": tag_map,
        "ambiguity_flags": ambiguity_flags,
        "summary": None
    }
    sessions[req.session_id] = sess_obj
    save_session_to_disk(req.session_id, sess_obj)
    return {
        "status": "ok", 
        "session_id": req.session_id,
        "spans_count": len(spans),
        "has_pdf": bool(tmp_path and tmp_path.exists())
    }

@app.get("/api/export/{session_id}")
async def export_redacted(
    session_id: str, 
    format: str = "txt", 
    mask_style: str = "INDEXED",
    preserve_length: bool = False,
    blackout: bool = False
):
    # Auto-cleanup expired files (excluding active sessions)
    _cleanup_inactive_temp_files(max_age_seconds=1800)
    sess = sessions.get(session_id)
    if not sess:
        loaded = load_session_from_disk(session_id)
        if loaded:
            sessions[session_id] = loaded
            sess = loaded
    if not sess:
        raise HTTPException(status_code=404, detail="Session not found")

    doc_data = sess["doc_data"]
    spans = sess["spans"]
    clean_stem = Path(doc_data.filename).stem

    # 1. Plaintext Export
    if format == "txt" or doc_data.file_type == "txt":
        redacted_text, _ = redact_text_with_placeholders(
            doc_data.full_text, spans, mask_style=mask_style, preserve_length=preserve_length
        )
        
        # Automated Verification Gate
        rejected_spans = [s for s in spans if not s.accepted or getattr(s, "rejected_by_user", False)]
        is_safe, leaks = verify_redacted_text(redacted_text, spans, rejected_spans=rejected_spans)
        if not is_safe:
            raise HTTPException(
                status_code=400,
                detail=f"Export Refused by Security Gate: Residual sensitive text detected: {leaks}"
            )

        # Apply clean alignment and formatting for downloaded file
        cleaned_text = clean_and_align_redacted_text(
            redacted_text,
            filename=doc_data.filename,
            mask_style=mask_style,
            include_banner=False
        )
        is_clean_safe, _ = verify_redacted_text(cleaned_text, spans, rejected_spans=rejected_spans)
        export_payload = cleaned_text if is_clean_safe else redacted_text

        out_name = f"redacted_{mask_style.lower()}_{clean_stem}.txt"
        out_file = config.OUTPUT_DIR / out_name
        out_file.write_text(export_payload, encoding="utf-8")

        response = FileResponse(out_file, media_type="text/plain; charset=utf-8", filename=out_name)
        response.headers["Cache-Control"] = "no-cache, no-store, must-revalidate"
        response.headers["Pragma"] = "no-cache"
        response.headers["Expires"] = "0"
        return response

    # 2. True PDF Redaction
    else:
        out_name = f"redacted_{mask_style.lower()}_{clean_stem}.pdf"
        out_file = config.OUTPUT_DIR / out_name
        try:
            if not sess.get("tmp_path") or not Path(sess["tmp_path"]).exists():
                candidate = config.UPLOAD_DIR / f"{session_id}.pdf"
                if candidate.exists():
                    sess["tmp_path"] = candidate
                else:
                    for p in sorted(config.UPLOAD_DIR.glob("*.pdf"), key=lambda x: x.stat().st_mtime, reverse=True):
                        try:
                            import fitz
                            d = fitz.open(p)
                            if len(d) > 0 and d[0].get_text("text")[:60] in doc_data.full_text:
                                sess["tmp_path"] = p
                                break
                        except Exception:
                            pass
            if not sess.get("tmp_path") or not Path(sess["tmp_path"]).exists():
                raise HTTPException(status_code=400, detail="Original PDF file not found on server for redaction. Please re-upload.")

            _, is_clean, leaks = redact_pdf(
                sess["tmp_path"], 
                out_file, 
                spans, 
                mask_style=mask_style, 
                preserve_length=preserve_length,
                blackout=blackout
            )
            if not is_clean:
                raise HTTPException(
                    status_code=400,
                    detail=f"Export Refused by Dual-Engine Verification Gate: Residual text detected: {leaks}"
                )
            response = FileResponse(out_file, media_type="application/pdf", filename=out_name)
            response.headers["Cache-Control"] = "no-cache, no-store, must-revalidate"
            response.headers["Pragma"] = "no-cache"
            response.headers["Expires"] = "0"
            return response
        except Exception as e:
            raise HTTPException(status_code=400, detail=f"Export Refused: {str(e)}")
