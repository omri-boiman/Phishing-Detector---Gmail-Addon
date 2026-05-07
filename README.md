# Gmail Phishing Detector

A Gmail Add-on that scores every email you open for phishing risk using five independent security signals, and explains the result in plain language.

---

## Architecture

```
Gmail (user opens email)
        │
        ▼
Google Apps Script (thin client)
  • Extracts sender, subject, body, headers
  • Computes SHA-256 hashes of attachments
  • Sends one POST /analyze request
        │  HTTPS (ngrok tunnel)
        ▼
FastAPI Backend
  ┌─────────────────────────────────────────────┐
  │  Round 1 — all signals run in parallel       │
  │  ┌──────────────┐  ┌──────────────────────┐ │
  │  │ DistilBERT   │  │ VirusTotal (URLs)    │ │
  │  │ phishing     │  │ VirusTotal (files)   │ │
  │  │ classifier   │  │ Google Safe Browsing │ │
  │  └──────────────┘  │ RDAP domain age      │ │
  │                    │ Header analysis      │ │
  │                    └──────────────────────┘ │
  │                                             │
  │  Round 2 — GPT-4o mini (explanation only)   │
  └─────────────────────────────────────────────┘
        │
        ▼
  Composite score 0–100 + verdict + plain-English explanation
        │
        ▼
Gmail sidebar card (rendered by GAS CardService)
```

---

## Project Structure

```
gmail-phishing-detector/
├── backend/
│   ├── __init__.py        # makes backend a Python package (enables relative imports)
│   ├── main.py            # FastAPI app: lifespan loader, /health, /analyze, auth, rate limiting
│   ├── config.py          # all env vars, signal weights, risk thresholds — tune here
│   ├── schemas.py         # Pydantic request/response models
│   ├── scoring.py         # sub-scorers + composite formula (extensible)
│   ├── callers.py         # async HTTP callers: VT, GSB, RDAP, GPT
│   ├── utils.py           # sanitize, language detection, header analysis, context builder
│   └── requirements.txt
├── frontend/
│   ├── Code.gs            # Google Apps Script: trigger, fetch, CardService UI
│   └── appsscript.json    # Add-on manifest: scopes, triggers
├── .env                   # API keys (never committed — see .gitignore)
├── .gitignore
└── README.md
```

---

## How the Score Works

Each of five independent signals produces a **sub-score 0–100**, then a weighted average produces the composite score:

| Signal | Weight | Sub-score |
|---|---|---|
| DistilBERT AI model | 35% | Model's phishing confidence (0–100, continuous) |
| VirusTotal URLs | 35% | `flagging engines / total engines × 100` (worst URL) |
| VirusTotal Files | 15% | `flagging engines / total engines × 100` (worst file) |
| Google Safe Browsing | 10% | Binary: 0 (clean) or 100 (flagged) |
| Email authentication | 3% | `failed checks / total checks × 100` (SPF/DKIM/DMARC) |
| Domain age | 2% | Linear decay: 100 at day 0 → 0 at day 180 |

**Verdict thresholds:**

| Score | Verdict | Label |
|---|---|---|
| > 60 | 🚨 HIGH | LIKELY A SCAM |
| > 25 | ⚠️ MEDIUM | USE CAUTION |
| ≤ 25 | ✅ LOW | LOOKS SAFE |

**Adding a new signal** requires three steps only:
1. Write `sub_<name>(data) -> float` in `scoring.py`
2. Add `"<name>": <weight>` to `SIGNAL_WEIGHTS` in `config.py` (adjust others to keep sum = 1.0)
3. Add `"<name>": sub_<name>(data)` to the `subs` dict in `compute_risk()`

---

## Non-English Email Handling

The DistilBERT model was fine-tuned on English phishing emails and produces false positives on foreign-language text. The system detects email language using `langdetect` before inference:

- If English makes up **≥ 35%** of the body → run the model normally
- If English makes up **< 35%** → skip inference, set model sub-score to 50 (neutral)

The remaining four signals (VT, GSB, RDAP, header checks) are language-agnostic and run on every email regardless of language. GPT appends a plain-language disclaimer when the model was skipped.

---

## Setup: Backend

### 1. Create a virtual environment

```powershell
cd "gmail phishing detector"
python -m venv venv
.\venv\Scripts\activate
```

### 2. Install dependencies

```powershell
# CPU-only torch — avoids a multi-GB CUDA download
pip install torch --index-url https://download.pytorch.org/whl/cpu
pip install -r backend/requirements.txt
```

### 3. Configure environment variables

Create a `.env` file in the project root:

```
API_KEY=your-secret-key
GITHUB_TOKEN=your-github-models-token
VT_API_KEY=your-virustotal-api-key
GSB_API_KEY=your-google-safe-browsing-api-key
```

| Variable | Where to get it |
|---|---|
| `API_KEY` | Any secret string you choose — must match `API_KEY` in `Code.gs` |
| `GITHUB_TOKEN` | [github.com/settings/tokens](https://github.com/settings/tokens) — gives access to GitHub Models (GPT-4o mini) |
| `VT_API_KEY` | [virustotal.com](https://www.virustotal.com) — free tier: 500 requests/day |
| `GSB_API_KEY` | [Google Cloud Console](https://console.cloud.google.com) → Safe Browsing API |

### 4. Start the server

```powershell
uvicorn backend.main:app --reload --port 8000
```

On first run, the DistilBERT model (~250 MB) is downloaded to `~/.cache/huggingface`. Wait for `[INFO] Model loaded.` before testing.

### 5. Start ngrok

```powershell
ngrok http 8000
```

Copy the `https://....ngrok-free.app` URL — you will need it in the next step.

> **Note:** ngrok free tier rotates the subdomain on every restart. Update `BACKEND_URL` in `Code.gs` each session.

### 6. Verify

```powershell
# Health check
Invoke-RestMethod -Uri "http://localhost:8000/health"
# → { status: "ok", model_loaded: true }

# Phishing sample (expect HIGH verdict)
$h = @{"X-API-Key" = "your-secret-key"}
$b = '{"sender":"security@paypa1.com","subject":"Urgent: Verify your account","body":"Your account has been suspended. Click here to verify your password within 24 hours."}'
Invoke-RestMethod -Uri "http://localhost:8000/analyze" -Method POST -ContentType "application/json" -Headers $h -Body $b
```

---

## Setup: Google Apps Script Frontend

1. Go to [script.google.com](https://script.google.com) and create a new project
2. Replace the default `Code.gs` contents with `frontend/Code.gs`
3. Create a new file `appsscript.json` and paste `frontend/appsscript.json` (enable "Show manifest file" in Project Settings first)
4. Update the two constants at the top of `Code.gs`:
   ```javascript
   var BACKEND_URL = "https://YOUR_NGROK_SUBDOMAIN.ngrok-free.app/analyze";
   var API_KEY     = "your-secret-key";   // must match API_KEY in .env
   ```
5. Click **Deploy → Test deployments → Install**
6. Open Gmail — the add-on sidebar appears when you open any email

---

## API Reference

### `GET /health`

No authentication required.

```json
{ "status": "ok", "model_loaded": true }
```

### `POST /analyze`

**Headers:** `X-API-Key: <your key>`  
**Rate limit:** 20 requests / minute per API key

**Request body:**
```json
{
  "sender":            "from@example.com",
  "subject":           "Urgent: verify your account",
  "body":              "plain text body...",
  "reply_to":          "other@domain.com",
  "auth_results":      "spf=pass dkim=fail dmarc=fail",
  "urls":              ["https://example.com/login"],
  "attachment_hashes": [{ "name": "invoice.pdf", "hash": "sha256hex..." }]
}
```

**Response:**
```json
{
  "score":       74,
  "risk_level":  "HIGH",
  "label":       "LIKELY A SCAM",
  "color":       "#B71C1C",
  "emoji":       "🚨",
  "explanation": "The link in this email was flagged by 68 security engines as malicious. The sender's domain was registered only 12 days ago, which is a common pattern in phishing campaigns.",
  "action":      "🚫  Do not click any links or open attachments. Delete this email and report it as spam."
}
```

---

## Design Decisions

### All signals run on the backend, not in Google Apps Script

An earlier design had GAS calling VirusTotal, GSB, and RDAP directly from the add-on. This was moved to the backend entirely. GAS has no real async primitives — calling five APIs sequentially would take 5–10 seconds and likely hit the 20s hard timeout. `asyncio.gather` on the backend runs all five signals simultaneously. API keys also never leave the server this way, and backend logic can be tested independently with curl or pytest.

### GPT is a translator, not a judge

GPT-4o mini is called *after* the verdict is fully determined and is explicitly told not to re-evaluate it. A hallucinating LLM cannot override a confirmed VirusTotal or GSB signal. The trade-off is that the explanation is sometimes less nuanced than it would be if GPT were given free rein — but the security outcome is fully deterministic and auditable, which matters more than prose quality.

### Local DistilBERT over an LLM API for classification

Running DistilBERT locally gives ~50ms inference, zero marginal cost per request, and no PII leaving the server. The trade-off is that the model is English-only, fixed to its training data, and cannot reason about novel attack patterns the way a large LLM can. The scoring architecture partially compensates — DistilBERT is only 35% of the composite score, so the other signals can override a wrong model prediction.

### Composite weighted score over a single model output

The raw DistilBERT output (a single probability) would not be a meaningful 0–100 score — a clean email with a malicious link attached would still score 5. The weighted average formula means every confirmed signal contributes proportionally: a VT-flagged URL alone pushes the score to MEDIUM; a VT hit combined with a GSB match pushes it to HIGH regardless of what the AI model thinks.

### Rate limiting keyed on API key, not on IP

All requests from Google Apps Script share the same Google egress IP address. IP-based rate limiting would apply a single bucket to every user of the add-on simultaneously. Keying on `X-API-Key` gives each client its own bucket. Issuing individual keys per user (no code change required) immediately gives per-user limits and audit logs.

---

## Security Model

| Threat | Mitigation |
|---|---|
| Unauthorized access | `hmac.compare_digest` timing-safe API key check on every request |
| Abuse / DoS | `slowapi` rate limiting: 20 req/min per API key |
| Prompt injection via email body | `sanitize_input` strips HTML and collapses whitespace before model inference; GPT receives pre-computed verdict, not raw email |
| API key exposure | `.env` in `.gitignore`; keys never sent to GAS |
| HTTPS | ngrok provides TLS termination; GAS `UrlFetchApp` requires HTTPS |

---

## Limitations

| Limitation | Detail |
|---|---|
| ngrok URL rotation | Free tier rotates subdomain on every restart — `BACKEND_URL` must be updated in `Code.gs` each session |
| English-biased model | DistilBERT is skipped for emails with < 35% English content; verdict falls back to VT/GSB/RDAP signals |
| Body truncation | Input is truncated to 1,800 characters before model inference (~512 tokens); content at the end of long emails is not read by the AI |
| VT free tier | 500 requests/day — at 3 URLs + 3 files per email, budget covers ~80 emails/day |
| GAS 20-second timeout | `UrlFetchApp` has a hard 20s limit; a slow backend returns an error card, not a crash |

---

## Future Improvements

### Better AI Models

The current DistilBERT model (`aamoshdahal/email-phishing-distilbert-finetuned`) is a strong baseline but has real limitations — it is English-only, trained on a fixed dataset, and produces a single probability rather than reasoning about specific threat patterns. Several directions exist:

- **Evaluate newer phishing-specific models** — the HuggingFace ecosystem is growing; models fine-tuned on more recent phishing campaigns (post-2023 LLM-generated phishing, QR-code phishing, etc.) may significantly outperform the current one
- **Larger BERT variants** — `roberta-base` or `deberta-v3-base` fine-tuned for phishing tend to outperform DistilBERT at the cost of higher inference latency; worth benchmarking once the system moves off a laptop
- **Replace single-label classification with multi-label** — a model that simultaneously detects phishing type (credential harvesting, malware delivery, BEC, etc.) would allow more specific user warnings and action recommendations

### Building Our Own Model

The most impactful long-term improvement is training a proprietary model on data we control:

- **Curate a labeled dataset** — collect real phishing emails from public threat feeds (PhishTank, OpenPhish, abuse.ch), enterprise honeypots, and user-reported samples; pair with legitimate email corpora (Enron dataset, TREC spam corpus)
- **Continuous retraining pipeline** — phishing tactics evolve faster than public model release cycles; a pipeline that retrains weekly on newly confirmed phishing samples keeps the model current in a way that a static HuggingFace checkpoint cannot
- **Fine-tune on domain-specific data** — phishing targeting supply-chain companies, financial institutions, or healthcare looks different from generic consumer phishing; a model trained on industry-specific samples would outperform a general one on those targets
- **Experiment with instruction-tuned LLMs as classifiers** — models like Mistral-7B or LLaMA-3-8B, prompted with few-shot phishing examples, may generalize better to novel attack patterns than a fine-tuned classifier; the trade-off is latency (~2–5s vs ~50ms for DistilBERT)

### Multilingual Support

No production-quality multilingual phishing detection model currently exists on HuggingFace. The gap is a research opportunity:

- **Build a multilingual phishing dataset** — translate confirmed phishing emails into target languages using an LLM, then validate with native speakers; Hebrew, Arabic, and Turkish are underserved markets with high phishing exposure
- **Fine-tune XLM-RoBERTa** — `xlm-roberta-base` supports 100 languages and has strong cross-lingual transfer; fine-tuning it on a multilingual phishing corpus would let the system replace the current English-only model and remove the language-detection fallback entirely
- **Cross-lingual zero-shot transfer** — research suggests that models fine-tuned on English phishing generalize partially to other languages when using multilingual base models; this is worth measuring before investing in full multilingual training data collection

### More Data Sources

The current signal set covers URLs, files, sender identity, and domain age. Several high-value sources are not yet integrated:

- **URLScan.io** — captures full page screenshots and DOM of visited URLs; detects phishing pages that VT misses because it renders JavaScript and checks visual similarity to login pages; adding `sub_urlscan()` requires only a new function in `scoring.py` and a weight in `config.py`
- **AbuseIPDB** — checks sender IP reputation; useful for detecting phishing sent from known malicious infrastructure even when the domain is new
- **WHOIS / historical registration data** — RDAP only returns current registration; services like DomainTools provide registration history, which catches domains that were parked for years and recently weaponized
- **Certificate Transparency logs** — newly issued TLS certificates for lookalike domains (e.g. `paypa1-secure.com`) appear in CT logs before they are used in campaigns; subscribing to CT feeds could enable proactive blocking
- **Threat intelligence feeds** — commercial feeds (Recorded Future, GreyNoise) and free feeds (abuse.ch URLhaus, Feodo Tracker) provide real-time indicators of compromise that complement retroactive VT scanning

### Performance

- **GPU inference** — moving DistilBERT to a GPU (even a small cloud T4) reduces inference time from ~150ms to ~10ms, making the total request latency dominated by the external API calls rather than the model
- **Model quantization** — applying INT8 or FP16 quantization via `optimum` reduces model size by ~4x and speeds up CPU inference by ~2x with minimal accuracy loss; no GPU required
- **Response caching** — identical email bodies (forwarded chains, newsletters) produce identical model scores; caching on a hash of the sanitized input would eliminate redundant inference entirely
- **Persistent tunnel** — deploying the backend to a fixed URL (Railway, Render, or EC2) removes the ngrok rotation problem and opens the door to a persistent connection pool instead of a cold-start HTTP round-trip per request
