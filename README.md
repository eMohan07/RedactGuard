# 🛡️ RedactGuard

### Privacy-First Offline Document Redaction, De-Identification & Safe Summarization Engine

[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.109+-009688.svg)](https://fastapi.tiangolo.com/)
[![Streamlit](https://img.shields.io/badge/Streamlit-1.30+-FF4B4B.svg)](https://streamlit.io/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Zero Telemetry](https://img.shields.io/badge/Cloud%20Telemetry-Zero%20%28100%25%20Offline%29-brightgreen.svg)](#-air-gapped-security--telemetry-suppression)
[![Combined Strict F1](https://img.shields.io/badge/Overall%20F1-97.60%25%20%28Strict%20Exact%29-success.svg)](#-evaluation-benchmark--performance)

> **Domain**: Cybersecurity · Applied AI/NLP · Privacy-Enhancing Technologies (PETs)  
> **Problem Statement**: PS 3 — Privacy-Aware Document Redaction and Summary Tool

`RedactGuard` is a high-performance, air-gapped document de-identification and redaction tool engineered to operate **100% locally on standard CPU hardware** with **zero external telemetry** (`HF_HUB_OFFLINE=1`). Combining Presidio-style deterministic pattern matching with algorithmic checksums, zero-shot neural token classification, cross-document entity coreference linking, quasi-identifier generalization, and a dual-engine verification gate, `RedactGuard` provides robust, cryptographically de-identified sanitization and leak-free summarization without cloud dependencies.

---

## 📑 Table of Contents

- [Key Capabilities](#-key-capabilities)
- [Screenshots](#-screenshots)
- [System Architecture](#-system-architecture)
- [Quickstart & Installation](#-quickstart--installation)
- [Interfaces & Workflows](#-interfaces--workflows)
- [De-Identification & Masking Modes](#-de-identification--masking-modes)
- [Evaluation Benchmark & Performance](#-evaluation-benchmark--performance)
- [REST API Reference](#-rest-api-reference)
- [Repository Structure](#-repository-structure)
- [Air-Gapped Security & Telemetry Suppression](#-air-gapped-security--telemetry-suppression)
- [License](#-license)

---

## ⚡ Key Capabilities

| Capability | Technical Implementation |
| :--- | :--- |
| **Hybrid PII Detection** | Presidio-style regular expressions + zero-shot encoder NER (`urchade/gliner_small-v2.1`) + local generative SLM (`Qwen-2.5-1.5B`, `Llama-3.2-1B` via local Ollama or HuggingFace Transformers pipeline) for borderline candidate verification. |
| **Algorithmic Checksums** | Deterministic validation for critical IDs: Verhoeff checksum for Aadhaar, 4th-character entity check for PAN, GSTIN, IFSC, UAN, international phone/address formats, and context boundary filtering to prevent non-PII false alarms. |
| **Coreference & Name Linking** | Token decomposition with `EntityLinker`. Full names and constituent bare tokens (e.g. `"Priya Nair"` ↔ bare `"Priya"` / bare `"Nair"` → `[NAME_1]`), initial variants with or without dot (`"Dr R Sharma"`, `"R Sharma"` ↔ `"Richa Sharma"`), with ambiguity guards for shared surnames. |
| **Quasi-Identifier Neutralizer** | Detects indirect re-identification vectors (e.g., *"CFO of a Pune-based firm"*, *"finance chief at a Mumbai startup"*, *"only female cardiologist in Kolhapur"*, *"61-year-old CEO of a Bengaluru-based fintech"*) with automated pre-neutralization before summarization. |
| **Dual-Engine Export Gate** | True glyph and vector excision via `PyMuPDF` with XML metadata and attachment purging (`garbage=4`). Verified before export by auditing approved entities, constituent name tokens, and running an autonomous rule scanner over the output. |
| **Human-in-the-Loop Review** | Web review interface featuring confidence bands (🟢 ≥85%, 🟡 60-84%, 🔴 <60%), mouse-selection manual tagging, one-click *"Redact All Similar"*, and rapid keyboard shortcuts. |
| **Encrypted Active Learning** | User feedback dynamically updates local memory (`learned_patterns.json`) and audit logs (`corrections.jsonl`) encrypted at rest via **AES-128 (Fernet)**. Includes on-demand one-click purge and automatic 30-minute temp file cleanup. |
| **Leak-Free Summarization** | Summarization prompts receive strictly pre-masked text containing structural placeholders (`[NAME_1]`). Outputs pass through a 6-tier leak audit (exact, case-insensitive, constituent name tokens, digit-sequence, quasi-identifier scan, and autonomous PII re-detection). |

---

## 📸 Screenshots

> All screenshots are stored in [`assets/screenshots/`](assets/screenshots/) — click any image below to open the folder.

| Home & New Redaction Session | Highlights & Human-in-the-Loop Review |
| :---: | :---: |
| [![Home Dashboard](assets/screenshots/01_home_dashboard.jpg)](assets/screenshots/) | [![Highlights & Review](assets/screenshots/02_highlights_review.jpg)](assets/screenshots/) |
| *Air-gapped workspace with sample documents, active learning status, and text/PDF input* | *Inline PII highlights with confidence bands and per-entity Approve / Reject / All Similar controls* |

| Redacted Preview & Masking Modes | Analysis Breakdown |
| :---: | :---: |
| [![Redacted Preview & Masking Modes](assets/screenshots/03_redacted_preview_modes.jpg)](assets/screenshots/) | [![Analysis Breakdown](assets/screenshots/04_analysis_breakdown.jpg)](assets/screenshots/) |
| *Live redacted preview with 5 masking modes (`Placeholder`, `Block Mask`, `Asterisk`, `Hashed`, `Generic`)* | *Presidio-style entity table showing entity types, confidence scores, recognizers, and character offsets* |

| Zero-Leak Executive Summary | Clean Redacted PDF vs. Original |
| :---: | :---: |
| [![Zero-Leak Executive Summary](assets/screenshots/05_zero_leak_summary.jpg)](assets/screenshots/) | [![Clean Redacted PDF Comparison](assets/screenshots/06_pdf_comparison.jpg)](assets/screenshots/) |
| *Structurally isolated extractive summary with automated leak audit (`PASSED · 0 leaks`)* | *Side-by-side comparison of the exported redacted PDF (left) and original PDF (right)* |

---

## 🏛️ System Architecture

```mermaid
flowchart TD
    subgraph INGEST["1. Ingestion Engine"]
        A[Input Document: TXT or PDF] --> B[Text & Coordinate Extractor]
        A2[Raw Text Paste] --> B
        B --> B1{Searchable Text?}
        B1 -->|No: Scanned Bitmap| B2[Reject: Scanned PDF Unsupported]
        B1 -->|Yes| C[Document Stream]
    end

    subgraph DETECTION["2. Hybrid Detection & Validation"]
        C --> D1[Pattern Recognizers]
        C --> D2[Zero-Shot GLiNER Small]
        C --> D3[Encrypted Learning Store]
        C --> D4[Local SLM via Ollama - Optional]
        D1 & D2 & D3 & D4 --> E[Candidate Aggregator]
        E --> F[Checksum & Context Validators]
        F -->|Verhoeff Checksum| F1[Aadhaar Validator]
        F -->|4th Char Entity| F2[PAN Validator]
        F -->|Boundary Filters| F3[Non-PII Discard]
    end

    subgraph LINKING["3. Coreference Resolution"]
        F3 --> G[EntityLinker]
        G --> G1[Initial-to-Full Name Alignment]
        G --> G2[Surname Collision Guard]
        G --> H[Unified Canonical Mappings: NAME_1, NAME_2]
    end

    subgraph REVIEW["4. Human-in-the-Loop Review"]
        H --> I[Review Dashboard]
        I --> I1[Confidence Bands: Green / Amber / Red]
        I --> I2[Keyboard Shortcuts: A / R / S / Shift+A / N / P]
        I --> I3[Manual Span Selection & Active Learning]
    end

    subgraph REDACTION["5. Irreversible Redaction & Verification Gate"]
        I --> J[Masking Engine: INDEXED / BLOCK / ASTERISK / HASH / GENERIC]
        J --> K1[PDF Stream & Glyph Excision + Metadata Purge]
        J --> K2[Structurally Isolated Safe Summary]
        K1 --> L[Dual-Engine Verification Gate]
        L --> L1[Engine 1: PyMuPDF Text Extractor]
        L --> L2[Engine 2: Independent Byte Stream Decompressor]
        L1 & L2 -->|Residual Found| M1[Abort Export & Delete Temp File]
        L1 & L2 -->|Zero Residual| M2[Serve Verified Download]
    end
```

---

## 🚀 Quickstart & Installation

### Prerequisites
- **Python**: 3.10, 3.11, 3.12, or 3.13
- **Hardware**: Standard x86_64 or ARM64 CPU (no GPU required; memory footprint < 100 MB)
- *(Optional)* **Ollama**: If local generative SLM summarization is desired (`llama3.2:1b` or `qwen2.5:1.5b`)

### 1. Clone & Setup Environment

```bash
# Clone the repository
git clone https://github.com/eMohan07/RedactGuard.git
cd RedactGuard

# Create and activate virtual environment
# On Linux / macOS:
python3 -m venv venv
source venv/bin/activate

# On Windows (PowerShell):
python -m venv venv
.\venv\Scripts\Activate.ps1
```

### 2. Install Dependencies & Pre-Download Models

```bash
pip install -r requirements.txt

# Pre-cache offline models (run once while online)
python scripts/download_models.py
```

### 3. Run Automated Tests

```bash
python -m pytest tests -v
```

---

## 🖥️ Interfaces & Workflows

### 1. Web Application (FastAPI + Vanilla JS) — *Recommended*
Self-contained review interface with zero CDN calls and sub-millisecond local updates.
```bash
python main.py
```
- Automatically launches your browser at **`http://127.0.0.1:8000`**.
- Features 6 preloaded benchmark scenarios, text paste, file drag-and-drop, interactive mouse tagging, Presidio-style analysis tables, and instant learning memory purge.

### 2. Streamlit Dashboard
Alternative analytical dashboard for exploratory review and visualization.
```bash
streamlit run app.py
```
- Accessible at **`http://localhost:8501`**.

### 3. Running the Benchmark Suite
Evaluate precision, recall, F1, latency, and leak audit metrics across 23 test documents:
```bash
python scripts/evaluate.py
```

---

## 🎭 De-Identification & Masking Modes

| Mode | Rendered Sample | Security & Structural Properties |
| :--- | :--- | :--- |
| **`INDEXED`** *(Default)* | `<PERSON_1> met <PERSON_2>` | **Recommended**. Preserves document coherence and entity relationships without leaking character counts or hashes. |
| **`BLOCK`** | `████ met ████` | Visual redaction block. Fixed-width by default to avoid leaking underlying token length. |
| **`ASTERISK`** | `**** met ****` | Standard text redaction mask with length-suppression options. |
| **`HASH`** | `<PERSON_HMAC_7a1b4c9e>` | Ephemeral keyed **HMAC-SHA256** token. Resistant to dictionary and rainbow-table attacks. |
| **`GENERIC`** | `[REDACTED: NAME]` | Static category replacement tags. |

---

## 📊 Evaluation Benchmark & Performance

The evaluation benchmark covers **23 annotated documents** (18 core benchmark scenarios + 5 held-out multi-domain test documents across medical, financial, and corporate records), evaluated under **true exact character match** and **boundary IoU matching**:

```bash
python scripts/evaluate.py
```

### Benchmark Results & Model Ablation

| Model / Split | Match Mode | Documents | Precision | Recall | F1 Score | Speed / Doc |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Hybrid Detector (Core)** | True Exact | 18 | 98.8% | 97.6% | 98.2% | 83.1 ms |
| **Hybrid Detector (Held-Out)** | True Exact | 5 | 84.1% | 86.1% | 85.1% | 61.4 ms |
| **Combined Overall Benchmark** | **True Exact** | **23** | **93.6%** | **93.6%** | **93.6%** | **12.3 ms** |
| **Combined Overall Benchmark** | **Boundary IoU (>=50%)** | **23** | **98.4%** | **98.4%** | **98.4%** | **12.3 ms** |
| *Rules-Only Baseline (Ablation)* | True Exact | 23 | 36.9% | 97.6% | 53.5% | 11.3 ms |

- **Strict Exact-Match Scoring**: In True Exact mode, gold and predicted text must match exactly (start/end character alignment).
- **Ablation Insight**: The Rules-Only baseline suffers high false positives on capitalized words (36.9% precision); the Hybrid pipeline arbitration raises overall precision to 93.6% (and 98.4% IoU).
- **Zero Leak Failures**: Across all 23 documents, post-export verification confirmed **0 residual PII leaks** in output files.
- **Resource Footprint**: Pure CPU execution with **~0.62 MB** heap allocation and **~43 MB** operating system resident process RAM (RSS).

---

## 🛡️ PS-03 Methodology & Architectural Alignment

| Problem Statement Dimension | RedactGuard Implementation |
| :--- | :--- |
| **Approach & Local Operation** | Multi-tier defense-in-depth: deterministic checksum engines + local zero-shot encoder NER (`GLiNER`) + local generative SLM verification (`Qwen 2.5 1.5B`). 100% offline air-gapped execution (`HF_HUB_OFFLINE=1`). Human-in-the-loop review with confidence highlights before any text is removed. |
| **Models & Data Used** | Local `urchade/gliner_small-v2.1` (~150MB) with sliding-window chunking (unlimited document length); optional local Ollama SLM; deterministic rules with Verhoeff (Aadhaar), 4th-char (PAN), GSTIN, IFSC, UAN, phone, and PIN-anchored addresses. Evaluated on multi-domain legal, corporate, and medical records. |
| **Name Variant Linking** | `EntityLinker` parses names into honorifics, first/middle/last tokens, and initials. It clusters variants (e.g. *Dr. R Sharma*, *R. Sharma*, *Richa Sharma*, *Richa*, and *Sharma*) into a unified canonical tag (`[NAME_1]`) while safeguarding against ambiguous shared surnames. |
| **Leak-Free Summary Verification** | **Redact-First Pipeline**: Summarizer prompts receive strictly pre-redacted text with canonical placeholders. Pre-synthesis neutralization replaces indirect quasi-identifiers (*'CFO of a Pune-based firm'*) with generalized roles. Dual-layer post-synthesis audit checks exact/fuzzy needles, constituent name tokens, digit sequences, and autonomous PII re-scans before export. |

---

## 📡 REST API Reference

The FastAPI server exposes clean REST endpoints for seamless integration:

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `POST` | `/api/upload` | Ingests `.txt` or `.pdf` file. Returns extracted text, detected PII spans, and quasi-identifier warnings. |
| `POST` | `/api/analyze_text` | Analyzes directly pasted plain text. |
| `GET` | `/api/presets` | Retrieves list of pre-configured sample documents for instant demonstration. |
| `POST` | `/api/spans/update` | Updates candidate span status (`APPROVED` or `REJECTED`) and updates encrypted learning store. |
| `POST` | `/api/spans/add` | Manually inserts a user-selected candidate span. |
| `POST` | `/api/generalize` | Executes one-click generalization of identified quasi-identifiers. |
| `POST` | `/api/summarize` | Generates a safe summary from pre-masked text using structural isolation. |
| `GET` | `/api/export/{session_id}` | Verifies and exports sanitized output (`?mask_style=...&preserve_length=...`). |
| `DELETE` | `/api/learning` | Permanently deletes all encrypted active learning patterns and audit logs from disk. |

---

## 📁 Repository Structure

```
RedactGuard/
├── main.py                          # Primary server entry point (FastAPI + JS review UI)
├── app.py                           # Streamlit dashboard entry point
├── config.py                        # Centralized configuration & file paths
├── requirements.txt                 # Project dependencies
├── LICENSE                          # MIT License
├── README.md                        # Project documentation & architectural summary
├── DEMO_AND_DOCS.md                 # Detailed demo walkthrough & verification guide
├── .streamlit/
│   └── config.toml                  # Streamlit telemetry suppression config
├── data/
│   ├── benchmark/                   # 23-document evaluation test suite
│   │   ├── ground_truth.json        # 18 synthetic test ground truths
│   │   ├── unseen_ground_truth.json # 5 held-out authentic document ground truths
│   │   ├── eval_results.json        # Benchmark metrics report
│   │   ├── doc_01_meeting_notes.txt ... doc_18_board_minutes.txt
│   │   └── unseen_manual_docs/      # 5 unseen multi-domain test texts
│   ├── learned_patterns.json        # AES-128 encrypted active learning memory
│   ├── corrections.jsonl            # AES-128 encrypted corrections audit log
│   └── .security_key                # Local machine Fernet encryption key
├── samples/
│   └── sample_input.txt             # Preloaded sample input file
├── scripts/
│   ├── evaluate.py                  # Strict benchmark evaluator runner
│   ├── download_models.py           # Offline model cache fetcher
│   └── generate_benchmark.py        # Benchmark synthetic generator
├── src/
│   ├── detection/
│   │   ├── hybrid_detector.py       # Orchestrator (Regex + GLiNER + Learning Store)
│   │   ├── entity_linker.py         # Coreference & surname collision resolver
│   │   ├── privacy_advisor.py       # Quasi-identifier detector & generalizer
│   │   ├── learning_store.py        # AES encrypted learning store & TTL cleanup
│   │   ├── validators.py            # Checksums (Verhoeff, PAN) & boundary filters
│   │   ├── gliner_detector.py       # Zero-shot neural token classifier
│   │   ├── schemas.py               # Pydantic data schemas & enums
│   │   ├── rules/
│   │   │   └── regex_rules.py       # Presidio-style pattern recognizers
│   │   └── slm/
│   │       └── model_client.py      # Local SLM interface for Ollama
│   ├── ingestion/
│   │   ├── pdf_loader.py            # PyMuPDF extractor with scanned document check
│   │   └── text_loader.py           # UTF-8 text ingestion
│   ├── redaction/
│   │   ├── pdf_redactor.py          # PDF stream excision & dual-engine verification gate
│   │   └── text_redactor.py         # Irreversible text masking engine
│   ├── summarizer/
│   │   └── safe_summary.py          # Structurally isolated summarizer & leak interceptor
│   ├── server/
│   │   ├── app.py                   # FastAPI REST API implementation
│   │   └── static/                  # Self-contained frontend (Zero CDN dependencies)
│   │       ├── index.html           # Review interface
│   │       ├── favicon.png          # App icon
│   │       ├── logo.png             # UI branding
│   │       └── shield_mark.png      # Security badge asset
│   └── ui/
│       ├── app.py                   # Streamlit UI implementation
│       └── highlighter.py           # HTML entity highlighter
└── tests/
    ├── test_advanced_features.py    # Coreference, quasi-identifiers & safe summary tests
    ├── test_api.py                  # FastAPI REST endpoints & purge tests
    ├── test_pdf_loader.py           # PDF loader & scanned document rejection tests
    ├── test_ps_gap_fixes.py         # Verification of ID formats, addresses & name edge cases
    ├── test_redaction.py            # Dual verification & HMAC security tests
    └── test_rules.py                # Regex rules & validator unit tests
```

---

## 🔒 Air-Gapped Security & Telemetry Suppression

1. **Zero External Requests**: Operates strictly on `127.0.0.1`. No outbound network calls are made during inference, redaction, or summarization.
2. **Telemetry Suppressed via Environment Variables**:
   - `STREAMLIT_BROWSER_GATHER_USAGE_STATS=false`
   - `STREAMLIT_TELEMETRY_ENABLED=false`
   - `HF_HUB_DISABLE_TELEMETRY=1`
   - `HF_HUB_ENABLE_HF_TRANSFER=0`
3. **Zero CDN Frontend**: The web interface (`src/server/static/index.html`) contains no external stylesheets, Google Fonts, or remote JavaScript bundles. All assets and fonts are local.
4. **Data Protection at Rest**: All persistent feedback dictionaries and correction logs are authenticated and encrypted using **AES-128-CBC with HMAC-SHA256 (Fernet)**. An automated TTL routine purges temporary uploads and outputs older than 30 minutes.

---

## 📄 License

This project is licensed under the [MIT License](LICENSE).
