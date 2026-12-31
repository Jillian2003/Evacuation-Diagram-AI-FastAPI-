from __future__ import annotations

from typing import Dict, Literal, Tuple, Any


ElementStatus = Literal["present", "uncertain", "missing"]


WEIGHTS: Dict[str, int] = {
    "primary_routes": 5,
    "assembly_point": 5,
    "ada_routes": 5,
    "fire_extinguishers": 4,
    "fire_alarms": 4,
    "first_aid": 3,
    "aed": 3,
    "hazmat_areas": 2,
    "legend": 2,
    "minor_labeling": 1,
}


def _risk_level_from_score(risk_score: int) -> str:
    if 0 <= risk_score <= 20:
        return "LOW"
    if 21 <= risk_score <= 40:
        return "MODERATE"
    if 41 <= risk_score <= 60:
        return "ELEVATED"
    if 61 <= risk_score <= 80:
        return "HIGH"
    return "CRITICAL"


def _apply_category_adjustments(base_weights: Dict[str, int], building_category: str) -> Dict[str, int]:
    adjusted = dict(base_weights)
    category = (building_category or "").strip().lower()
    if category == "residential":
        adjusted["assembly_point"] = adjusted.get("assembly_point", 0) + 1
    elif category == "academic":
        adjusted["ada_routes"] = adjusted.get("ada_routes", 0) + 1
    return adjusted


def _coerce_status(value: Any) -> ElementStatus:
    v = (value or "").strip().lower() if isinstance(value, str) else ""
    if v in ("present", "uncertain", "missing"):
        return v  # type: ignore[return-value]
    return "uncertain"


def calculate_risk(detections: dict, building_category: str) -> dict:
    """Calculate a confidence-adjusted life-safety risk score on a normalized 0–100 scale.

    Framework:
    - Each element is a tri-state status: "present", "uncertain", or "missing".
    - Missing elements apply 100% of their weight as penalty.
    - Uncertain elements apply 40% of their weight as penalty (confidence adjustment).
    - Present elements apply 0 penalty.

    Normalization:
    - total_penalty is divided by max_possible_score (sum of adjusted weights), scaled to 0–100.
    - risk_score is the rounded integer risk percentage, capped to [0, 100].
    - compliance_percentage is 100 - risk_score, capped to [0, 100].

    Context adjustment:
    - residential: +1 weight to assembly_point
    - academic: +1 weight to ada_routes

    Returns a production-friendly JSON-serializable dict:
    {
      "risk_score": int,
      "compliance_percentage": int,
      "risk_level": str,
      "penalty_breakdown": {element: penalty_float},
      "priority_ranking": [{"element": str, "weight": int}, ...]
    }
    """

    weights = _apply_category_adjustments(WEIGHTS, building_category)
    statuses: Dict[str, ElementStatus] = {k: _coerce_status(v) for k, v in (detections or {}).items()}

    total_penalty = 0.0
    penalty_breakdown: Dict[str, float] = {}
    priority_items: Dict[str, int] = {}

    for element, weight in weights.items():
        status = statuses.get(element, "uncertain")
        if status == "missing":
            penalty = float(weight)
        elif status == "uncertain":
            penalty = float(weight) * 0.4
        else:
            penalty = 0.0

        if penalty > 0:
            penalty_breakdown[element] = round(penalty, 2)
            priority_items[element] = weight

        total_penalty += penalty

    max_possible_score = float(sum(weights.values())) or 1.0
    risk_percentage = (total_penalty / max_possible_score) * 100.0
    risk_score = int(round(risk_percentage))
    risk_score = max(0, min(100, risk_score))

    compliance_percentage = 100 - risk_score
    compliance_percentage = max(0, min(100, compliance_percentage))

    # Rank only non-present elements by adjusted weight, then penalty, then name.
    # This avoids double-counting and yields a stable ordering.
    ranking: Tuple[Tuple[str, int, float], ...] = tuple(
        sorted(
            (
                (e, w, float(penalty_breakdown.get(e, 0.0)))
                for e, w in priority_items.items()
            ),
            key=lambda x: (x[1], x[2], x[0]),
            reverse=True,
        )
    )
    priority_ranking = [{"element": e, "weight": w} for (e, w, _p) in ranking]

    return {
        "risk_score": risk_score,
        "compliance_percentage": compliance_percentage,
        "risk_level": _risk_level_from_score(risk_score),
        "penalty_breakdown": penalty_breakdown,
        "priority_ranking": priority_ranking,
    }
