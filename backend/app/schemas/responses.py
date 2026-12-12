from typing import Literal

from pydantic import BaseModel, Field


class IndicatorResponse(BaseModel):
    type: str
    description: str
    weight: int = Field(ge=0, le=100)
    severity: Literal["low", "medium", "high"]
    source: str


class ScanSummary(BaseModel):
    id: str
    scan_type: Literal["url", "email"]
    sanitized_input: str
    risk_score: int = Field(ge=0, le=100)
    classification: Literal[
        "LOW RISK", "SUSPICIOUS", "HIGH RISK", "LIKELY PHISHING", "INCONCLUSIVE"
    ]
    prediction_probability: float | None = Field(ge=0, le=1)
    analysis_mode: Literal[
        "heuristic-only", "heuristic+ml", "heuristic+reputation", "heuristic+ml+reputation"
    ]
    model_version: str | None
    created_at: str
    status: str


class ScanReport(ScanSummary):
    model_threshold: float | None = Field(default=None, ge=0.5, le=1)
    reputation: dict | None = None
    indicators: list[IndicatorResponse]
    explanation: str
    recommendations: list[str]
    limitations: list[str]
    features: dict[str, float] | None = None
    extracted_urls: list[dict] | None = None
    sender_analysis: dict | None = None
    content_analysis: dict | None = None
    attachments: list[dict] | None = None


class ScanPage(BaseModel):
    items: list[ScanSummary]
    total: int
    page: int
    size: int
