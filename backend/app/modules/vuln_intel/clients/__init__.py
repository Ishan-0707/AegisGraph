"""External threat-intelligence API clients for NVD, CISA KEV, FIRST EPSS, and MITRE ATT&CK."""

from app.modules.vuln_intel.clients.attack import (
    BASELINE_ATTACK_TECHNIQUES,
    CWE_TO_ATTACK_MAP,
    AttackClient,
    AttackMappingCandidate,
    AttackTechniqueRecord,
    map_cwes_to_attack,
)
from app.modules.vuln_intel.clients.base import AsyncIntelHttpClient, ProviderClientError
from app.modules.vuln_intel.clients.epss import EpssClient, EpssRecord
from app.modules.vuln_intel.clients.kev import KevCatalogResult, KevClient, KevRecord
from app.modules.vuln_intel.clients.nvd import NvdClient, NvdCveRecord

__all__ = [
    "AsyncIntelHttpClient",
    "AttackClient",
    "AttackMappingCandidate",
    "AttackTechniqueRecord",
    "BASELINE_ATTACK_TECHNIQUES",
    "CWE_TO_ATTACK_MAP",
    "EpssClient",
    "EpssRecord",
    "KevCatalogResult",
    "KevClient",
    "KevRecord",
    "NvdClient",
    "NvdCveRecord",
    "ProviderClientError",
    "map_cwes_to_attack",
]
