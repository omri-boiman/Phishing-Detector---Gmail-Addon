import os

from dotenv import load_dotenv

load_dotenv()

API_KEY      = os.environ.get("API_KEY")
GITHUB_TOKEN = os.environ.get("GITHUB_TOKEN")
VT_API_KEY   = os.environ.get("VT_API_KEY")
GSB_API_KEY  = os.environ.get("GSB_API_KEY")

MODEL_NAME      = "aamoshdahal/email-phishing-distilbert-finetuned"
MAX_CHAR_LENGTH = 1800
MAX_URLS        = 3
TRUSTED_DOMAINS = frozenset({
    "gmail.com", "outlook.com", "yahoo.com", "hotmail.com",
    "google.com", "microsoft.com", "apple.com",
})

# ---------------------------------------------------------------------------
# Signal weights — fractional weights that sum to 1.0
# Each signal produces a 0-100 sub-score; composite = weighted average.
# Tune here without touching any scoring logic.
# ---------------------------------------------------------------------------

SIGNAL_WEIGHTS = {
    "distilbert": 0.35,   # AI model phishing confidence (0-100, continuous)
    "vt_url":     0.35,   # worst URL: flagging engines / total engines × 100
    "vt_file":    0.15,   # worst attachment: flagging engines / total × 100
    "gsb":        0.10,   # Google Safe Browsing binary hit → 0 or 100
    "headers":    0.03,   # failed auth checks / total checks × 100
    "domain_age": 0.02,   # inverse decay: 100 at day 0 → 0 at day 180
}

RISK_THRESHOLDS = {"HIGH": 60, "MEDIUM": 25}
