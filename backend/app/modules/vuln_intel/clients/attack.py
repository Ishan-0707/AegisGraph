"""MITRE ATT&CK STIX client and defensible CWE-to-ATT&CK technique mapper."""

from dataclasses import dataclass, field

import httpx

from app.core.config import Settings
from app.modules.vuln_intel.clients.base import AsyncIntelHttpClient, ProviderClientError


@dataclass(frozen=True)
class AttackTechniqueRecord:
    """Official MITRE ATT&CK technique reference metadata."""

    technique_id: str
    name: str
    tactic_names: list[str] = field(default_factory=list)
    description: str | None = None
    reference_urls: list[str] = field(default_factory=list)
    platforms: list[str] = field(default_factory=list)
    is_subtechnique: bool = False
    source: str = "curated_baseline"


@dataclass(frozen=True)
class AttackMappingCandidate:
    """Defensible CWE-backed ATT&CK technique relationship."""

    technique_id: str
    mapping_source: str
    confidence_basis: str
    rationale: str


# Official ATT&CK baseline metadata so CWE-backed mappings remain usable offline or if STIX fails.
BASELINE_ATTACK_TECHNIQUES: dict[str, AttackTechniqueRecord] = {
    "T1190": AttackTechniqueRecord(
        technique_id="T1190",
        name="Exploit Public-Facing Application",
        tactic_names=["initial-access"],
        description=(
            "Adversaries may attempt to exploit a weakness in an Internet-facing host or system "
            "to initially access a network."
        ),
        reference_urls=["https://attack.mitre.org/techniques/T1190/"],
        platforms=["Containers", "IaaS", "Linux", "Network Devices", "Windows", "macOS"],
    ),
    "T1059": AttackTechniqueRecord(
        technique_id="T1059",
        name="Command and Scripting Interpreter",
        tactic_names=["execution"],
        description=(
            "Adversaries may abuse command and script interpreters to execute commands, scripts, "
            "or binaries."
        ),
        reference_urls=["https://attack.mitre.org/techniques/T1059/"],
        platforms=["Linux", "Network Devices", "Windows", "macOS"],
    ),
    "T1552": AttackTechniqueRecord(
        technique_id="T1552",
        name="Unsecured Credentials",
        tactic_names=["credential-access"],
        description=(
            "Adversaries may search compromised systems or source repositories to find and obtain "
            "insecurely stored credentials."
        ),
        reference_urls=["https://attack.mitre.org/techniques/T1552/"],
        platforms=["Containers", "IaaS", "Linux", "SaaS", "Windows", "macOS"],
    ),
    "T1078": AttackTechniqueRecord(
        technique_id="T1078",
        name="Valid Accounts",
        tactic_names=["defense-evasion", "persistence", "privilege-escalation", "initial-access"],
        description=(
            "Adversaries may obtain and abuse credentials or authentication bypass flaws affecting "
            "existing accounts."
        ),
        reference_urls=["https://attack.mitre.org/techniques/T1078/"],
        platforms=["Containers", "IaaS", "Identity Provider", "Linux", "SaaS", "Windows", "macOS"],
    ),
    "T1505": AttackTechniqueRecord(
        technique_id="T1505",
        name="Server Software Component",
        tactic_names=["persistence"],
        description=(
            "Adversaries may abuse legitimate extensible development features of servers, such as "
            "unrestricted file uploads or malicious web shells."
        ),
        reference_urls=["https://attack.mitre.org/techniques/T1505/"],
        platforms=["Linux", "Network Devices", "Windows", "macOS"],
    ),
    "T1203": AttackTechniqueRecord(
        technique_id="T1203",
        name="Exploitation for Client Execution",
        tactic_names=["execution"],
        description=(
            "Adversaries may exploit software vulnerabilities in client applications or native "
            "libraries to execute arbitrary code."
        ),
        reference_urls=["https://attack.mitre.org/techniques/T1203/"],
        platforms=["Linux", "Windows", "macOS"],
    ),
}


# Strict, conservative CWE -> ATT&CK mappings where a concrete weakness-to-technique link exists.
# Unknown or non-mapped CWEs intentionally yield no mapping rather than fabricating relationships.
CWE_TO_ATTACK_MAP: dict[str, list[tuple[str, str]]] = {
    "CWE-78": [
        ("T1059", "OS command injection weakness enables arbitrary command/script execution."),
    ],
    "CWE-77": [
        ("T1059", "Command injection weakness allows invocation of OS/script interpreters."),
    ],
    "CWE-94": [
        ("T1059", "Improper control of code generation permits arbitrary script execution."),
    ],
    "CWE-89": [
        ("T1190", "SQL injection flaw in application handlers is a primary initial-access vector."),
    ],
    "CWE-79": [
        ("T1190", "Cross-site scripting weakness in web applications supports web exploitation."),
    ],
    "CWE-22": [
        ("T1190", "Path traversal vulnerability exposes server files/handlers to exploitation."),
    ],
    "CWE-502": [
        ("T1190", "Unsafe deserialization weakness permits remote payload exploitation."),
    ],
    "CWE-918": [
        ("T1190", "Server-side request forgery (SSRF) exposes application backend exploitation."),
    ],
    "CWE-611": [
        ("T1190", "XML external entity (XXE) processing flaw enables application exploitation."),
    ],
    "CWE-434": [
        ("T1505", "Unrestricted file upload allows planting malicious server components."),
        ("T1190", "Unrestricted upload flaws in exposed services support initial exploitation."),
    ],
    "CWE-798": [
        ("T1552", "Hardcoded credentials leave sensitive secrets exposed in source/config."),
    ],
    "CWE-259": [
        ("T1552", "Hardcoded password creates unsecured credential exposure."),
    ],
    "CWE-321": [
        ("T1552", "Hardcoded cryptographic key constitutes unsecured credential material."),
    ],
    "CWE-522": [
        ("T1552", "Insufficiently protected credentials expose authentication secrets."),
    ],
    "CWE-287": [
        ("T1078", "Improper authentication weakness undermines account access validation."),
    ],
    "CWE-306": [
        ("T1078", "Missing authentication for critical function permits unauthorized account use."),
    ],
    "CWE-288": [
        ("T1078", "Authentication bypass using alternate path undermines account validation."),
    ],
    "CWE-119": [
        ("T1203", "Memory buffer bounds corruption enables code execution via crafted input."),
    ],
    "CWE-120": [
        ("T1203", "Classic buffer copy without bounds check enables memory-corruption execution."),
    ],
    "CWE-416": [
        ("T1203", "Use-after-free memory corruption enables execution via crafted payloads."),
    ],
    "CWE-787": [
        ("T1203", "Out-of-bounds write corruption enables arbitrary code execution."),
    ],
}


def map_cwes_to_attack(cwe_ids: list[str]) -> list[AttackMappingCandidate]:
    """Map verified CWE identifiers to defensible ATT&CK techniques without guessing."""
    seen: dict[str, AttackMappingCandidate] = {}
    for raw_cwe in cwe_ids:
        cwe = raw_cwe.strip().upper()
        for tech_id, rationale in CWE_TO_ATTACK_MAP.get(cwe, []):
            if tech_id not in seen:
                seen[tech_id] = AttackMappingCandidate(
                    technique_id=tech_id,
                    mapping_source="cwe_attack_crosswalk",
                    confidence_basis=f"Verified CWE association ({cwe})",
                    rationale=f"{cwe}: {rationale}",
                )
    return list(seen.values())


class AttackClient:
    """Async client for refreshing MITRE Enterprise ATT&CK STIX technique metadata."""

    def __init__(
        self,
        settings: Settings,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
        max_retries: int = 1,
    ) -> None:
        self.stix_url = settings.mitre_attack_stix_url
        self.http = AsyncIntelHttpClient(
            provider="attack",
            timeout_seconds=float(max(settings.intel_http_timeout_seconds, 30)),
            max_retries=max_retries,
            transport=transport,
        )

    async def fetch_stix_techniques(
        self,
        *,
        technique_ids: set[str] | None = None,
    ) -> dict[str, AttackTechniqueRecord]:
        """Fetch MITRE ATT&CK STIX bundle and extract requested (or baseline) techniques."""
        _, payload = await self.http.get_json(self.stix_url)
        if not isinstance(payload, dict) or not isinstance(payload.get("objects"), list):
            raise ProviderClientError(
                provider="attack",
                message="MITRE ATT&CK STIX bundle missing 'objects' list.",
                retryable=False,
            )

        target_ids = technique_ids or set(BASELINE_ATTACK_TECHNIQUES.keys())
        records: dict[str, AttackTechniqueRecord] = {}

        for obj in payload["objects"]:
            if not isinstance(obj, dict) or obj.get("type") != "attack-pattern":
                continue
            if obj.get("revoked") or obj.get("x_mitre_deprecated"):
                continue

            tech_id: str | None = None
            urls: list[str] = []
            for ref in obj.get("external_references") or []:
                if not isinstance(ref, dict):
                    continue
                if ref.get("source_name") == "mitre-attack" and ref.get("external_id"):
                    tech_id = str(ref["external_id"]).upper()
                url = str(ref.get("url") or "").strip()
                if url.startswith(("https://", "http://")) and url not in urls:
                    urls.append(url[:500])

            if not tech_id or tech_id not in target_ids:
                continue

            tactics: list[str] = []
            for phase in obj.get("kill_chain_phases") or []:
                if isinstance(phase, dict) and phase.get("phase_name"):
                    p = str(phase["phase_name"]).lower()
                    if p not in tactics:
                        tactics.append(p)

            platforms = [
                str(p) for p in (obj.get("x_mitre_platforms") or []) if isinstance(p, str)
            ]
            records[tech_id] = AttackTechniqueRecord(
                technique_id=tech_id,
                name=str(obj.get("name") or tech_id)[:200],
                tactic_names=tactics,
                description=str(obj.get("description") or "") or None,
                reference_urls=urls[:10],
                platforms=platforms[:15],
                is_subtechnique=bool(obj.get("x_mitre_is_subtechnique", False)),
                source="mitre_stix",
            )

        return records
