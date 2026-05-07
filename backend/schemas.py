from typing import List

from pydantic import BaseModel, field_validator

from .config import MAX_URLS


class AttachmentHash(BaseModel):
    name: str
    hash: str


class AnalyzeRequest(BaseModel):
    sender:            str
    subject:           str
    body:              str
    reply_to:          str = ""
    auth_results:      str = ""
    urls:              List[str] = []
    attachment_hashes: List[AttachmentHash] = []

    @field_validator("body")
    @classmethod
    def body_not_empty(cls, v: str) -> str:
        if not v.strip():
            raise ValueError("body must not be empty")
        return v

    @field_validator("urls")
    @classmethod
    def cap_urls(cls, v: list) -> list:
        return v[:MAX_URLS]


class AnalyzeResponse(BaseModel):
    score:       int   # DistilBERT phishing probability 0-100
    risk_level:  str   # HIGH | MEDIUM | LOW  (combined multi-signal verdict)
    label:       str   # LIKELY A SCAM | USE CAUTION | LOOKS SAFE
    color:       str   # hex color for the GAS card
    emoji:       str
    explanation: str   # plain-English GPT text
    action:      str   # what the user should do
