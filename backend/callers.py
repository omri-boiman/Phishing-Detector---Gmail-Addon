import base64
from datetime import datetime, timezone
from typing import List, Optional

import httpx

from .config import GITHUB_TOKEN, GSB_API_KEY, TRUSTED_DOMAINS, VT_API_KEY
from .utils import extract_domain, vt_label


async def call_vt_url(client: httpx.AsyncClient, url: str) -> dict:
    if not VT_API_KEY:
        return {"url": url, "label": "Not scanned", "malicious": 0, "total": 0}
    try:
        url_id = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
        r = await client.get(
            f"https://www.virustotal.com/api/v3/urls/{url_id}",
            headers={"x-apikey": VT_API_KEY},
        )
        stats = r.json()["data"]["attributes"]["last_analysis_stats"] if r.status_code == 200 else None
        return {"url": url, **vt_label(stats)}
    except Exception:
        return {"url": url, "label": "Error", "malicious": 0, "total": 0}


async def call_vt_file(client: httpx.AsyncClient, name: str, hash_str: str) -> dict:
    if not VT_API_KEY:
        return {"name": name, "label": "Not scanned", "malicious": 0, "total": 0}
    try:
        r = await client.get(
            f"https://www.virustotal.com/api/v3/files/{hash_str}",
            headers={"x-apikey": VT_API_KEY},
        )
        stats = r.json()["data"]["attributes"]["last_analysis_stats"] if r.status_code == 200 else None
        return {"name": name, **vt_label(stats)}
    except Exception:
        return {"name": name, "label": "Error", "malicious": 0, "total": 0}


async def call_gsb(client: httpx.AsyncClient, urls: List[str]) -> dict:
    if not GSB_API_KEY or not urls:
        return {"flagged": []}
    try:
        r = await client.post(
            f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={GSB_API_KEY}",
            json={
                "client": {"clientId": "malicious-email-scorer", "clientVersion": "1.0"},
                "threatInfo": {
                    "threatTypes":      ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"],
                    "platformTypes":    ["ANY_PLATFORM"],
                    "threatEntryTypes": ["URL"],
                    "threatEntries":    [{"url": u} for u in urls],
                },
            },
        )
        if r.status_code != 200:
            return {"flagged": []}
        return {"flagged": [m["threat"]["url"] for m in r.json().get("matches", [])]}
    except Exception:
        return {"flagged": []}


async def call_rdap(client: httpx.AsyncClient, domain: Optional[str]) -> Optional[dict]:
    if not domain:
        return None
    if domain in TRUSTED_DOMAINS:
        return {"domain": domain, "age_in_days": 9999, "trusted": True}
    try:
        r = await client.get(f"https://rdap.org/domain/{domain}", follow_redirects=True)
        if r.status_code != 200:
            return {"domain": domain, "age_in_days": None}
        for event in r.json().get("events", []):
            if event.get("eventAction") == "registration":
                try:
                    reg = datetime.fromisoformat(event["eventDate"].replace("Z", "+00:00"))
                    return {"domain": domain, "age_in_days": (datetime.now(timezone.utc) - reg).days}
                except Exception:
                    pass
        return {"domain": domain, "age_in_days": None}
    except Exception:
        return {"domain": domain, "age_in_days": None}


async def call_gpt(client: httpx.AsyncClient, context: str, risk_level: str, language: str = "en") -> str:
    if not GITHUB_TOKEN:
        return "AI explanation unavailable — GITHUB_TOKEN not configured."

    verdict_word = {"HIGH": "dangerous", "MEDIUM": "suspicious", "LOW": "safe"}[risk_level]
    tone = {
        "HIGH":   "Be direct and firm — this email is dangerous. Don't sugarcoat it.",
        "MEDIUM": "Be calm but clear — something is off and the person should be careful.",
        "LOW":    "Be warm and reassuring — this email is fine.",
    }[risk_level]

    non_english_disclaimer = (
        f"\n\nIMPORTANT: This email was written in a non-English language (detected: {language}). "
        "Our AI phishing model only works on English text, so it was not used for this scan. "
        "The verdict is based solely on link safety checks, file scans, sender identity verification, and domain age. "
        "You MUST include a short disclaimer at the end of your response telling the user this in plain language "
        "(e.g. 'Note: our AI reading model was skipped because this email isn't in English — "
        "the score may be slightly different than usual.')."
    ) if language != "en" else ""

    prompt = (
        f"You are a friendly assistant explaining an email safety check to someone with no tech background. {tone}\n\n"
        f"Our security systems have already determined this email is {verdict_word}. "
        "Your job is ONLY to explain that verdict — do NOT re-evaluate or contradict it.\n\n"
        f"Here is what our security tools found:\n{context}\n\n"
        "Write exactly 2 short sentences in plain, everyday language:\n"
        f"1. The single most important reason this email is {verdict_word} — no technical terms "
        "(e.g. say 'we couldn't verify the sender is who they claim' instead of 'SPF failed'; "
        "say 'the email signature was invalid' instead of 'DKIM failed').\n"
        "2. One extra detail from the findings that supports the verdict."
        f"{non_english_disclaimer}"
    )

    try:
        r = await client.post(
            "https://models.inference.ai.azure.com/chat/completions",
            json={"model": "gpt-4o-mini", "messages": [{"role": "user", "content": prompt}],
                  "max_tokens": 200, "temperature": 0.2},
            headers={"Authorization": f"Bearer {GITHUB_TOKEN}"},
        )
        if r.status_code == 429:
            return "Our AI assistant is busy — the verdict above is based on our security scans."
        if r.status_code != 200:
            return "AI explanation unavailable right now."
        return r.json()["choices"][0]["message"]["content"]
    except Exception:
        return "AI explanation unavailable."
