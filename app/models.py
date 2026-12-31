from __future__ import annotations

from pydantic import BaseModel # type: ignore
from typing import Dict, List, Literal


ElementStatus = Literal["present", "uncertain", "missing"]


class VisionResult(BaseModel):
    # Tri-state detection results
    primary_routes: ElementStatus
    assembly_point: ElementStatus
    ada_routes: ElementStatus
    fire_extinguishers: ElementStatus
    fire_alarms: ElementStatus
    first_aid: ElementStatus
    aed: ElementStatus
    hazmat_areas: ElementStatus
    legend: ElementStatus
    minor_labeling: ElementStatus


class RiskItem(BaseModel):
    name: str
    weight: int


class RiskResult(BaseModel):
    total_score: int
    risk_level: str
    ranked_missing_items: List[RiskItem]


class ComplianceResult(BaseModel):
    deficiencies: List[str]


DetectionsDict = Dict[str, ElementStatus]
