import asyncio
import hmac
from contextlib import asynccontextmanager

import httpx
from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from transformers import pipeline

from .callers import call_gsb, call_gpt, call_rdap, call_vt_file, call_vt_url
from .config import API_KEY, MODEL_NAME
from .schemas import AnalyzeRequest, AnalyzeResponse
from .scoring import compute_risk
from .utils import analyze_headers, build_context, convert_score, detect_language, extract_domain, sanitize_input


# ---------------------------------------------------------------------------
# Startup: load model once
# ---------------------------------------------------------------------------

@asynccontextmanager
async def lifespan(app: FastAPI):
    print(f"[INFO] Loading model '{MODEL_NAME}' ...")
    try:
        app.state.classifier = pipeline(
            "text-classification", model=MODEL_NAME, truncation=True, max_length=512
        )
        app.state.model_loaded = True
        print("[INFO] Model loaded.")
    except Exception as exc:
        app.state.classifier = None
        app.state.model_loaded = False
        print(f"[ERROR] Model failed to load: {exc}")
    yield


# ---------------------------------------------------------------------------
# App + rate limiter
# Keys by X-API-Key header (not IP) — all GAS requests share the same Google IP,
# so IP-based limiting would bucket every user together.
# ---------------------------------------------------------------------------

def _key_by_api_key(request: Request) -> str:
    return request.headers.get("X-API-Key", request.client.host)

limiter = Limiter(key_func=_key_by_api_key)

app = FastAPI(title="Malicious Email Scorer", version="2.0.0", lifespan=lifespan)
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["GET", "POST"],
    allow_headers=["*"],
)


# ---------------------------------------------------------------------------
# Auth
# ---------------------------------------------------------------------------

async def verify_api_key(request: Request) -> None:
    if not API_KEY:
        raise HTTPException(status_code=500, detail="API_KEY not configured on server")
    key = request.headers.get("X-API-Key", "")
    if not key or not hmac.compare_digest(key, API_KEY):
        raise HTTPException(status_code=401, detail="Invalid or missing API key")


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------

@app.get("/health")
async def health():
    return {"status": "ok", "model_loaded": getattr(app.state, "model_loaded", False)}


@app.post("/analyze", response_model=AnalyzeResponse, dependencies=[Depends(verify_api_key)])
@limiter.limit("20/minute")
async def analyze(request: Request, payload: AnalyzeRequest):
    if not getattr(app.state, "model_loaded", False):
        raise HTTPException(status_code=503, detail="Model not loaded — check server logs")

    combined = (
        f"{sanitize_input(payload.sender)} "
        f"{sanitize_input(payload.subject)} "
        f"{sanitize_input(payload.body)}"
    )

    language = detect_language(payload.body)
    is_english = language == "en"

    # Model is CPU-bound — run in thread pool so it doesn't block the event loop.
    # Skip inference for non-English: the model is English-only and would produce
    # false positives on foreign text. Use 50 (neutral) so other signals decide.
    if is_english:
        try:
            loop   = asyncio.get_running_loop()
            result = await loop.run_in_executor(None, lambda: app.state.classifier(combined)[0])
            model_score = convert_score(result["label"], result["score"])
        except Exception as exc:
            raise HTTPException(status_code=500, detail=f"Model inference failed: {exc}")
    else:
        model_score = 50
        print(f"[INFO] Non-English email detected (lang={language}) — DistilBERT skipped, model_score set to neutral 50")
    domain      = extract_domain(payload.sender)

    # Round 1: all external HTTP calls in parallel
    async with httpx.AsyncClient(timeout=10.0) as client:
        tasks = (
            [call_gsb(client, payload.urls), call_rdap(client, domain)]
            + [call_vt_url(client, u) for u in payload.urls]
            + [call_vt_file(client, att.name, att.hash) for att in payload.attachment_hashes[:3]]
        )
        raw = await asyncio.gather(*tasks, return_exceptions=True)

    n_urls  = len(payload.urls)
    n_files = len(payload.attachment_hashes[:3])

    gsb_result    = raw[0] if not isinstance(raw[0], Exception) else {"flagged": []}
    domain_result = raw[1] if not isinstance(raw[1], Exception) else {"domain": domain, "age_in_days": None}
    vt_urls  = [raw[2 + i] if not isinstance(raw[2 + i], Exception)
                else {"url": payload.urls[i], "label": "Error", "malicious": 0, "total": 0}
                for i in range(n_urls)]
    vt_files = [raw[2 + n_urls + j] if not isinstance(raw[2 + n_urls + j], Exception)
                else {"name": payload.attachment_hashes[j].name, "label": "Error", "malicious": 0, "total": 0}
                for j in range(n_files)]

    header_findings = analyze_headers(payload.sender, payload.reply_to, payload.auth_results)
    risk    = compute_risk(model_score, vt_urls, vt_files, gsb_result.get("flagged", []), header_findings, domain_result)
    context = build_context(payload.sender, payload.subject, payload.body,
                            model_score, vt_urls, vt_files, gsb_result, header_findings, domain_result,
                            language=language)

    # Round 2: GPT synthesis (needs all Round 1 results)
    async with httpx.AsyncClient(timeout=20.0) as client:
        explanation = await call_gpt(client, context, risk["level"], language=language)

    print(f"[DEBUG] model_score={model_score} composite_score={risk['score']} risk={risk['level']}")
    return AnalyzeResponse(
        score=risk["score"],
        risk_level=risk["level"],
        label=risk["label"],
        color=risk["color"],
        emoji=risk["emoji"],
        explanation=explanation,
        action=risk["action"],
    )
