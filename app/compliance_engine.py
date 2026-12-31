from __future__ import annotations

from typing import List

from .models import DetectionsDict


OSHA_REF = "OSHA 29 CFR 1910.38"
NFPA_REF = "NFPA 101 Life Safety Code"
ADA_REF = "ADA Standards for Accessible Design"


def evaluate_compliance(detections: DetectionsDict) -> List[str]:
    """Return a list of descriptive deficiencies based on missing elements.

    Wording is intentionally soft and non-legalistic, e.g.:
    "This map appears to lack elements commonly required under ...".
    """

    notes: List[str] = []

    def is_present(key: str) -> bool:
        return detections.get(key) == "present"

    if not is_present("primary_routes"):
        notes.append(
            f"This map appears to lack clearly indicated primary routes, "
            f"which are commonly required under {OSHA_REF} and {NFPA_REF}."
        )

    if not is_present("assembly_point"):
        notes.append(
            f"This map appears to lack a clearly marked assembly point, an element often expected "
            f"in evacuation procedures referenced by {OSHA_REF} and {NFPA_REF}."
        )

    if not is_present("fire_extinguishers") or not is_present("fire_alarms"):
        notes.append(
            f"Fire extinguishers and/or fire alarm pull stations do not appear to be marked, "
            f"which may be inconsistent with typical practices under {NFPA_REF}."
        )

    if not is_present("ada_routes"):
        notes.append(
            f"Accessible egress routes are not clearly indicated, "
            f"which may not align with expectations in {ADA_REF}."
        )

    if not is_present("legend"):
        notes.append(
            "The map does not appear to include a legend, which can make symbols and routes "
            "less interpretable to building occupants."
        )

    if not notes:
        notes.append(
            "No obvious checklist deficiencies were detected, but this automated review is "
            "preliminary and should be confirmed by a qualified safety professional."
        )

    return notes
