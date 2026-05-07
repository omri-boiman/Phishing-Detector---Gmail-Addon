from typing import Optional

from .config import RISK_THRESHOLDS, SIGNAL_WEIGHTS


# ---------------------------------------------------------------------------
# Sub-scorers — each returns a float 0-100.
# To add a new signal:
#   1. Add a sub_<name>() function here
#   2. Add "<name>": <weight> to SIGNAL_WEIGHTS in config.py
#   3. Call sub_<name>() inside compute_risk() and add to `subs`
# ---------------------------------------------------------------------------

def sub_distilbert(model_score: int) -> float:
    return float(model_score)


def sub_vt_urls(vt_urls: list) -> float:
    ratios = [u["malicious"] / u["total"] * 100 for u in vt_urls if u["total"] > 0]
    return max(ratios) if ratios else 0.0


def sub_vt_files(vt_files: list) -> float:
    ratios = [f["malicious"] / f["total"] * 100 for f in vt_files if f["total"] > 0]
    return max(ratios) if ratios else 0.0


def sub_gsb(gsb_flagged: list) -> float:
    return 100.0 if gsb_flagged else 0.0


def sub_headers(header_findings: list) -> float:
    flags = sum(1 for h in header_findings if h["flag"])
    return flags / max(len(header_findings), 1) * 100


def sub_domain_age(domain_result: Optional[dict]) -> float:
    if not domain_result or domain_result.get("trusted"):
        return 0.0
    age = domain_result.get("age_in_days")
    if age is None:
        return 0.0
    # Linear decay: 100 at day 0 → 0 at day 180; clamped to [0, 100]
    return max(0.0, min(100.0, (180 - age) / 1.8))


# ---------------------------------------------------------------------------
# Aggregator
# ---------------------------------------------------------------------------

def compute_risk(model_score: int, vt_urls: list, vt_files: list,
                 gsb_flagged: list, header_findings: list, domain_result: Optional[dict]) -> dict:

    subs = {
        "distilbert": sub_distilbert(model_score),
        "vt_url":     sub_vt_urls(vt_urls),
        "vt_file":    sub_vt_files(vt_files),
        "gsb":        sub_gsb(gsb_flagged),
        "headers":    sub_headers(header_findings),
        "domain_age": sub_domain_age(domain_result),
    }

    score = min(100, round(sum(SIGNAL_WEIGHTS[k] * v for k, v in subs.items())))
    print(f"[DEBUG] sub-scores={subs} composite={score}")

    if score > RISK_THRESHOLDS["HIGH"]:
        return {
            "score": score, "level": "HIGH", "color": "#B71C1C", "emoji": "🚨",
            "label": "LIKELY A SCAM",
            "action": "🚫  Do not click any links or open attachments. Delete this email and report it as spam.",
        }
    if score > RISK_THRESHOLDS["MEDIUM"]:
        return {
            "score": score, "level": "MEDIUM", "color": "#E65100", "emoji": "⚠️",
            "label": "USE CAUTION",
            "action": "🔍  Before clicking anything, verify this is really from who it claims to be — call or message them another way.",
        }
    return {
        "score": score, "level": "LOW", "color": "#1B5E20", "emoji": "✅",
        "label": "LOOKS SAFE",
        "action": "👍  No action needed. This email looks legitimate.",
    }
