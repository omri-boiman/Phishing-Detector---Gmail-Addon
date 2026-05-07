import html
import re
from typing import Optional

from bs4 import BeautifulSoup
from langdetect import DetectorFactory, detect_langs
from langdetect.lang_detect_exception import LangDetectException

from .config import MAX_CHAR_LENGTH

DetectorFactory.seed = 0  # make langdetect deterministic


def sanitize_input(text: str) -> str:
    text = BeautifulSoup(text, "html.parser").get_text(separator=" ")
    text = html.unescape(text)
    text = re.sub(r"\s+", " ", text).strip()
    return text[:MAX_CHAR_LENGTH]


def detect_language(text: str) -> str:
    """Return 'en' if English makes up ≥35% of the text, otherwise return the dominant language.
    Uses probability distribution across all detected languages so mixed-language emails
    (e.g. Hebrew body + English phishing text) are handled correctly."""
    try:
        langs = detect_langs(text[:500])
        for lang in langs:
            if lang.lang == "en" and lang.prob >= 0.35:
                return "en"
        return langs[0].lang
    except LangDetectException:
        return "unknown"


def convert_score(label: str, confidence: float) -> int:
    if "phishing" in label.lower() or label == "LABEL_1":
        return round(confidence * 100)
    return round((1 - confidence) * 100)


def extract_domain(email: str) -> Optional[str]:
    match = re.search(r"@([\w.-]+)", email)
    if not match:
        return None
    parts = match.group(1).lower().split(".")
    return ".".join(parts[-2:]) if len(parts) > 2 else match.group(1).lower()


def vt_label(stats: Optional[dict]) -> dict:
    if not stats:
        return {"label": "Not scanned", "malicious": 0, "total": 0}
    mal   = stats.get("malicious", 0) + stats.get("suspicious", 0)
    total = mal + stats.get("clean", 0) + stats.get("harmless", 0) + stats.get("undetected", 0)
    text  = "Clean" if mal == 0 else "Suspicious" if mal <= 3 else "Malicious"
    return {"label": text, "malicious": mal, "total": total}


def analyze_headers(sender: str, reply_to: str, auth_results: str) -> list:
    findings = []
    if reply_to:
        from_domain  = extract_domain(sender)
        reply_domain = extract_domain(reply_to)
        if from_domain and reply_domain and from_domain != reply_domain:
            findings.append({"flag": True, "text": f"Reply-To domain ({reply_domain}) differs from sender ({from_domain})"})

    if auth_results:
        if re.search(r"spf=(fail|softfail)", auth_results, re.I):
            findings.append({"flag": True,  "text": "SPF failed"})
        elif re.search(r"spf=pass", auth_results, re.I):
            findings.append({"flag": False, "text": "SPF passed"})
        if re.search(r"dkim=fail", auth_results, re.I):
            findings.append({"flag": True,  "text": "DKIM failed"})
        elif re.search(r"dkim=pass", auth_results, re.I):
            findings.append({"flag": False, "text": "DKIM passed"})
        if re.search(r"dmarc=fail", auth_results, re.I):
            findings.append({"flag": True,  "text": "DMARC failed"})
        elif re.search(r"dmarc=pass", auth_results, re.I):
            findings.append({"flag": False, "text": "DMARC passed"})

    if not findings:
        findings.append({"flag": False, "text": "No authentication headers (internal or forwarded email)"})
    return findings


def build_context(sender: str, subject: str, body: str, model_score: int,
                  vt_urls: list, vt_files: list, gsb_result: dict,
                  header_findings: list, domain_result: Optional[dict],
                  language: str = "en") -> str:
    lines = [
        f"Email from: {sender}",
        f"Subject: {subject}",
        f"Body (first 800 chars): {body[:800]}",
        "",
        "Security scan results:",
        f"- Detected language: {language}" + ("" if language == "en" else " (AI model score unavailable for non-English — other signals used)"),
        f"- AI phishing model score: " + (f"{model_score}/100" if language == "en" else "N/A (non-English email)"),
        f"- Email identity verification: {'; '.join(('FAILED' if h['flag'] else 'passed') + ': ' + h['text'] for h in header_findings)}",
    ]
    if domain_result:
        if domain_result.get("trusted"):
            lines.append(f"- Sender domain: {domain_result['domain']} (trusted provider)")
        elif domain_result.get("age_in_days") is not None:
            lines.append(f"- Sender domain age: {domain_result['age_in_days']} days old")
        else:
            lines.append("- Sender domain age: could not be determined")

    if vt_urls:
        parts = []
        for u in vt_urls:
            suffix = f" ({u['malicious']} of {u['total']} engines flagged)" if u["total"] > 0 else " (not in database)"
            parts.append(f"{u['url']} → {u['label']}{suffix}")
        lines.append(f"- Links found: {'; '.join(parts)}")
    else:
        lines.append("- Links found: none")

    if gsb_result.get("flagged"):
        lines.append(f"- Google flagged as dangerous: {', '.join(gsb_result['flagged'])}")
    if vt_files:
        lines.append(f"- Attachments: {'; '.join(f['name'] + ' → ' + f['label'] for f in vt_files)}")

    return "\n".join(lines)
