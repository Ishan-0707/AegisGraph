"""Deterministic, explainable vulnerability prioritization engine (v1.0)."""

from dataclasses import dataclass
from typing import Any

PRIORITY_FORMULA_VERSION = "v1.0"

_SCANNER_SEVERITY_FALLBACK = {
    "critical": 30.0,
    "high": 22.0,
    "medium": 13.0,
    "low": 6.0,
    "info": 2.0,
}

_ASSET_CRITICALITY_POINTS = {
    "critical": 11.0,
    "high": 8.0,
    "medium": 4.0,
    "low": 1.0,
}

_ASSET_ENV_POINTS = {
    "production": 4.0,
    "staging": 2.0,
    "development": 0.0,
    "testing": 0.0,
    "sandbox": 0.0,
    "other": 0.0,
}


@dataclass(frozen=True)
class PriorityAssessment:
    """Computed priority score, level, and full signal breakdown."""

    priority_score: float
    priority_level: str
    priority_explanation: dict[str, Any]


def classify_priority_level(
    score: float,
    *,
    has_cvss: bool,
    has_epss: bool,
    is_kev: bool,
    scanner_severity: str,
) -> str:
    """Map composite score (0-100) to Critical, High, Medium, Low, or Unrated."""
    if not has_cvss and not has_epss and not is_kev and scanner_severity == "info" and score < 15.0:
        return "unrated"
    if score >= 75.0:
        return "critical"
    if score >= 50.0:
        return "high"
    if score >= 25.0:
        return "medium"
    if score > 0.0:
        return "low"
    return "unrated"


def compute_vulnerability_priority(
    *,
    scanner_severity: str,
    cvss_score: float | None = None,
    epss_probability: float | None = None,
    epss_percentile: float | None = None,
    is_kev: bool = False,
    asset_criticality: str | None = None,
    asset_environment: str | None = None,
    package_name: str | None = None,
    has_cve: bool = False,
    observation_count: int = 1,
    has_remediation: bool = False,
) -> PriorityAssessment:
    """Compute transparent 0-100 risk priority keeping raw external scores separate."""
    missing_signals: list[str] = []
    factors: list[dict[str, Any]] = []

    # 1. Base Severity / CVSS (max 35.0 pts)
    if cvss_score is not None:
        clamped_cvss = max(0.0, min(10.0, float(cvss_score)))
        base_pts = round((clamped_cvss / 10.0) * 35.0, 2)
        factors.append(
            {
                "signal": "nvd_cvss",
                "weight_max": 35.0,
                "points": base_pts,
                "raw_value": clamped_cvss,
                "reason": f"Official NVD CVSS base score {clamped_cvss:.1f}/10.0.",
            }
        )
    else:
        base_pts = _SCANNER_SEVERITY_FALLBACK.get(scanner_severity, 13.0)
        missing_signals.append("nvd_cvss_unavailable")
        factors.append(
            {
                "signal": "scanner_severity_fallback",
                "weight_max": 35.0,
                "points": base_pts,
                "raw_value": scanner_severity,
                "reason": (
                    f"NVD CVSS score unavailable; using scanner severity '{scanner_severity}'."
                ),
            }
        )

    # 2. FIRST EPSS Exploitation Probability (max 25.0 pts)
    if epss_probability is not None:
        clamped_epss = max(0.0, min(1.0, float(epss_probability)))
        epss_pts = round(clamped_epss * 25.0, 2)
        factors.append(
            {
                "signal": "first_epss",
                "weight_max": 25.0,
                "points": epss_pts,
                "raw_value": round(clamped_epss, 5),
                "percentile": (
                    round(float(epss_percentile), 5) if epss_percentile is not None else None
                ),
                "reason": (
                    f"FIRST EPSS 30-day exploitation probability {clamped_epss * 100:.2f}%."
                ),
            }
        )
    else:
        epss_pts = 0.0
        missing_signals.append("first_epss_unavailable")
        factors.append(
            {
                "signal": "first_epss",
                "weight_max": 25.0,
                "points": 0.0,
                "raw_value": None,
                "reason": "FIRST EPSS probability not available for this finding.",
            }
        )

    # 3. CISA KEV Known Exploitation Signal (0 or 20.0 pts)
    if is_kev:
        kev_pts = 20.0
        factors.append(
            {
                "signal": "cisa_kev",
                "weight_max": 20.0,
                "points": kev_pts,
                "raw_value": True,
                "reason": (
                    "Listed in CISA KEV catalog (active exploitation in the wild; "
                    "does not prove local compromise)."
                ),
            }
        )
    else:
        kev_pts = 0.0
        factors.append(
            {
                "signal": "cisa_kev",
                "weight_max": 20.0,
                "points": 0.0,
                "raw_value": False,
                "reason": "Not currently listed in CISA KEV catalog.",
            }
        )

    # 4. Asset Criticality & Environment Exposure (max 15.0 pts)
    if asset_criticality:
        crit_pts = _ASSET_CRITICALITY_POINTS.get(asset_criticality, 4.0)
        env_pts = _ASSET_ENV_POINTS.get(asset_environment or "other", 0.0)
        asset_pts = round(min(15.0, crit_pts + env_pts), 2)
        factors.append(
            {
                "signal": "asset_context",
                "weight_max": 15.0,
                "points": asset_pts,
                "raw_value": {
                    "criticality": asset_criticality,
                    "environment": asset_environment or "other",
                },
                "reason": (
                    f"Associated {asset_criticality}-criticality asset in "
                    f"{asset_environment or 'other'} environment."
                ),
            }
        )
    else:
        asset_pts = 3.0
        missing_signals.append("asset_context_unassigned")
        factors.append(
            {
                "signal": "asset_context",
                "weight_max": 15.0,
                "points": asset_pts,
                "raw_value": None,
                "reason": "No workspace asset linked; baseline unassigned context applied.",
            }
        )

    # 5. Evidence Confidence & Remediation Actionability (max 5.0 pts)
    confidence_pts = 1.0
    if observation_count > 1:
        confidence_pts = 3.0
    elif has_cve or package_name:
        confidence_pts = 2.0
    remediation_pts = 2.0 if has_remediation else 0.0
    evidence_pts = round(min(5.0, confidence_pts + remediation_pts), 2)
    factors.append(
        {
            "signal": "evidence_and_remediation",
            "weight_max": 5.0,
            "points": evidence_pts,
            "raw_value": {
                "observation_count": observation_count,
                "has_package_or_cve": bool(package_name or has_cve),
                "has_remediation": has_remediation,
            },
            "reason": (
                f"{observation_count} scanner observation(s); "
                f"{'remediation/fix available' if has_remediation else 'no fix metadata yet'}."
            ),
        }
    )

    total = round(min(100.0, base_pts + epss_pts + kev_pts + asset_pts + evidence_pts), 2)
    level = classify_priority_level(
        total,
        has_cvss=(cvss_score is not None),
        has_epss=(epss_probability is not None),
        is_kev=is_kev,
        scanner_severity=scanner_severity,
    )

    explanation = {
        "formula_version": PRIORITY_FORMULA_VERSION,
        "notice": (
            "Derived AegisGraph priority score (0-100) for triage ordering; "
            "not an official CVSS, EPSS, or CISA severity rating."
        ),
        "thresholds": {"critical": 75.0, "high": 50.0, "medium": 25.0, "low": 0.1},
        "total_score": total,
        "priority_level": level,
        "raw_scores": {
            "cvss_score": cvss_score,
            "epss_probability": epss_probability,
            "epss_percentile": epss_percentile,
            "is_kev": is_kev,
            "scanner_severity": scanner_severity,
        },
        "missing_signals": missing_signals,
        "factors": factors,
    }
    return PriorityAssessment(
        priority_score=total,
        priority_level=level,
        priority_explanation=explanation,
    )
