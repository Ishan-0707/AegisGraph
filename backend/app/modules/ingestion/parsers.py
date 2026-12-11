"""Deterministic normalizers for Semgrep, OSV-Scanner, Trivy, and SBOM artifacts."""

import hashlib
import re
from dataclasses import dataclass, field
from typing import Any

_SECRET_PATTERN = re.compile(
    r"(?i)(token|password|passwd|secret|api_key|apikey|authorization|bearer)\s*[:=]\s*[^\s,;\"']+"
)


def redact_secrets(text: str | None, max_len: int = 4000) -> str | None:
    """Redact potential secret assignments and bound excerpt length."""
    if text is None:
        return None
    redacted = _SECRET_PATTERN.sub(r"\1=[REDACTED]", text)
    if len(redacted) > max_len:
        return redacted[:max_len] + "...[truncated]"
    return redacted


@dataclass(frozen=True)
class NormalizedFinding:
    """Normalized Phase 3 security finding ready for DB persistence."""

    source_scanner: str
    rule_id: str | None
    title: str
    description: str | None
    severity: str
    file_path: str | None = None
    line_start: int | None = None
    line_end: int | None = None
    package_name: str | None = None
    package_version: str | None = None
    fixed_version: str | None = None
    cve_ids: list[str] = field(default_factory=list)
    cwe_ids: list[str] = field(default_factory=list)
    evidence_json: dict[str, Any] = field(default_factory=dict)
    remediation: str | None = None
    raw_source_ref: dict[str, Any] = field(default_factory=dict)
    fingerprint: str = ""


@dataclass(frozen=True)
class NormalizedPackage:
    """Normalized SBOM/dependency package inventory entry."""

    name: str
    version: str | None
    ecosystem: str | None
    purl: str | None
    license: str | None
    source_format: str


def _make_fingerprint(*parts: object) -> str:
    joined = "|".join(str(p or "") for p in parts)
    return hashlib.sha256(joined.encode("utf-8")).hexdigest()


def _normalize_severity(raw: str | None) -> str:
    val = (raw or "medium").strip().lower()
    mapping = {
        "critical": "critical",
        "error": "high",
        "high": "high",
        "warning": "medium",
        "medium": "medium",
        "moderate": "medium",
        "low": "low",
        "note": "low",
        "info": "info",
        "informational": "info",
        "unknown": "info",
    }
    return mapping.get(val, "medium")


def _extract_cwe_ids(value: Any) -> list[str]:
    found: list[str] = []
    items = value if isinstance(value, list) else ([value] if value else [])
    for item in items:
        matches = re.findall(r"CWE-\d+", str(item), flags=re.IGNORECASE)
        for m in matches:
            up = m.upper()
            if up not in found:
                found.append(up)
    return found


def _extract_cve_ids(*values: Any) -> list[str]:
    found: list[str] = []
    for val in values:
        items = val if isinstance(val, list) else ([val] if val else [])
        for item in items:
            matches = re.findall(r"CVE-\d{4}-\d{4,}", str(item), flags=re.IGNORECASE)
            for m in matches:
                up = m.upper()
                if up not in found:
                    found.append(up)
    return found


def parse_semgrep_output(payload: dict[str, Any]) -> list[NormalizedFinding]:
    """Normalize Semgrep JSON or SARIF output into NormalizedFinding entries."""
    findings: list[NormalizedFinding] = []

    # Standard Semgrep JSON format
    if isinstance(payload.get("results"), list):
        for idx, item in enumerate(payload["results"]):
            if not isinstance(item, dict):
                continue
            extra = item.get("extra") if isinstance(item.get("extra"), dict) else {}
            metadata = extra.get("metadata") if isinstance(extra.get("metadata"), dict) else {}
            start = item.get("start") if isinstance(item.get("start"), dict) else {}
            end = item.get("end") if isinstance(item.get("end"), dict) else {}
            rule_id = str(item.get("check_id") or "semgrep-rule")
            file_path = str(item.get("path") or "") or None
            line_start = start.get("line") if isinstance(start.get("line"), int) else None
            line_end = end.get("line") if isinstance(end.get("line"), int) else None
            message = str(extra.get("message") or rule_id)
            raw_severity = str(extra.get("severity") or metadata.get("impact") or "medium")
            severity = _normalize_severity(raw_severity)
            cwe_ids = _extract_cwe_ids(metadata.get("cwe"))
            cve_ids = _extract_cve_ids(metadata.get("cve"), rule_id, message)
            snippet = redact_secrets(str(extra.get("lines") or ""), max_len=1000)
            remediation = str(extra.get("fix") or metadata.get("fix") or "") or None

            findings.append(
                NormalizedFinding(
                    source_scanner="semgrep",
                    rule_id=rule_id[:255],
                    title=message[:280],
                    description=message,
                    severity=severity,
                    file_path=file_path,
                    line_start=line_start,
                    line_end=line_end,
                    cve_ids=cve_ids,
                    cwe_ids=cwe_ids,
                    evidence_json={
                        "snippet": snippet,
                        "references": metadata.get("references", []),
                        "category": metadata.get("category"),
                    },
                    remediation=remediation,
                    raw_source_ref={
                        "format": "semgrep_json",
                        "result_index": idx,
                        "check_id": rule_id,
                    },
                    fingerprint=_make_fingerprint("semgrep", rule_id, file_path, line_start),
                )
            )
        return findings

    # SARIF fallback (Semgrep --sarif)
    if isinstance(payload.get("runs"), list):
        for run_idx, run in enumerate(payload["runs"]):
            if not isinstance(run, dict):
                continue
            rules_by_id: dict[str, dict[str, Any]] = {}
            driver = (run.get("tool") or {}).get("driver") or {}
            for r in driver.get("rules") or []:
                if isinstance(r, dict) and r.get("id"):
                    rules_by_id[str(r["id"])] = r
            for res_idx, res in enumerate(run.get("results") or []):
                if not isinstance(res, dict):
                    continue
                rule_id = str(res.get("ruleId") or "semgrep-sarif-rule")
                rule_meta = rules_by_id.get(rule_id, {})
                msg = str((res.get("message") or {}).get("text") or rule_id)
                severity = _normalize_severity(str(res.get("level") or "warning"))
                locs = res.get("locations") or []
                raw_loc = locs[0] if locs and isinstance(locs[0], dict) else {}
                phys = raw_loc.get("physicalLocation") or {}
                file_path = ((phys.get("artifactLocation") or {}).get("uri")) or None
                region = phys.get("region") or {}
                raw_start = region.get("startLine")
                raw_end = region.get("endLine")
                line_start = raw_start if isinstance(raw_start, int) else None
                line_end = raw_end if isinstance(raw_end, int) else None
                cwe_ids = _extract_cwe_ids((rule_meta.get("properties") or {}).get("tags"))
                findings.append(
                    NormalizedFinding(
                        source_scanner="semgrep",
                        rule_id=rule_id[:255],
                        title=msg[:280],
                        description=msg,
                        severity=severity,
                        file_path=file_path,
                        line_start=line_start,
                        line_end=line_end,
                        cwe_ids=cwe_ids,
                        evidence_json={"sarif_level": res.get("level")},
                        raw_source_ref={
                            "format": "sarif",
                            "run_index": run_idx,
                            "result_index": res_idx,
                            "rule_id": rule_id,
                        },
                        fingerprint=_make_fingerprint("semgrep", rule_id, file_path, line_start),
                    )
                )
    return findings


def _osv_severity_from_vuln(vuln: dict[str, Any], group: dict[str, Any] | None = None) -> str:
    if group and group.get("max_severity"):
        try:
            score = float(group["max_severity"])
            if score >= 9.0:
                return "critical"
            if score >= 7.0:
                return "high"
            if score >= 4.0:
                return "medium"
            return "low"
        except (TypeError, ValueError):
            pass
    db_spec = vuln.get("database_specific")
    if isinstance(db_spec, dict) and db_spec.get("severity"):
        return _normalize_severity(str(db_spec["severity"]))
    return "medium"


def _osv_fixed_version(vuln: dict[str, Any], pkg_name: str) -> str | None:
    for aff in vuln.get("affected") or []:
        if not isinstance(aff, dict):
            continue
        pkg = aff.get("package") or {}
        if pkg.get("name") and str(pkg["name"]).lower() != pkg_name.lower():
            continue
        for rng in aff.get("ranges") or []:
            for ev in (rng.get("events") or []) if isinstance(rng, dict) else []:
                if isinstance(ev, dict) and ev.get("fixed"):
                    return str(ev["fixed"])[:120]
    return None


def parse_osv_output(
    payload: dict[str, Any],
) -> tuple[list[NormalizedFinding], list[NormalizedPackage]]:
    """Normalize OSV-Scanner v1/v2 JSON into findings and package inventory."""
    findings: list[NormalizedFinding] = []
    packages: list[NormalizedPackage] = []
    seen_pkgs: set[tuple[str, str | None, str | None]] = set()

    for res_idx, res in enumerate(payload.get("results") or []):
        if not isinstance(res, dict):
            continue
        source_info = res.get("source") if isinstance(res.get("source"), dict) else {}
        source_path = str(source_info.get("path") or "") or None

        for pkg_idx, pkg_entry in enumerate(res.get("packages") or []):
            if not isinstance(pkg_entry, dict):
                continue
            raw_pkg = pkg_entry.get("package")
            pkg_meta = raw_pkg if isinstance(raw_pkg, dict) else {}
            pkg_name = str(pkg_meta.get("name") or "unknown-package")
            pkg_version = str(pkg_meta.get("version") or "") or None
            ecosystem = str(pkg_meta.get("ecosystem") or "") or None
            purl = str(pkg_meta.get("purl") or "") or None

            pkg_key = (pkg_name, pkg_version, ecosystem)
            if pkg_key not in seen_pkgs:
                seen_pkgs.add(pkg_key)
                packages.append(
                    NormalizedPackage(
                        name=pkg_name[:255],
                        version=pkg_version[:120] if pkg_version else None,
                        ecosystem=ecosystem[:64] if ecosystem else None,
                        purl=purl[:500] if purl else None,
                        license=None,
                        source_format="osv-scanner",
                    )
                )

            groups_by_id: dict[str, dict[str, Any]] = {}
            for grp in pkg_entry.get("groups") or []:
                if isinstance(grp, dict):
                    for gid in grp.get("ids") or []:
                        groups_by_id[str(gid)] = grp

            for v_idx, vuln in enumerate(pkg_entry.get("vulnerabilities") or []):
                if not isinstance(vuln, dict):
                    continue
                vuln_id = str(vuln.get("id") or "OSV-UNKNOWN")
                aliases = vuln.get("aliases") or []
                cve_ids = _extract_cve_ids(vuln_id, aliases)
                raw_db_spec = vuln.get("database_specific")
                db_spec = raw_db_spec if isinstance(raw_db_spec, dict) else {}
                cwe_ids = _extract_cwe_ids(db_spec.get("cwe_ids"))
                summary = str(
                    vuln.get("summary")
                    or vuln.get("details")
                    or f"Vulnerability {vuln_id} in {pkg_name}"
                )
                details = str(vuln.get("details") or summary)
                fixed_ver = _osv_fixed_version(vuln, pkg_name)
                severity = _osv_severity_from_vuln(vuln, groups_by_id.get(vuln_id))
                remediation = (
                    f"Upgrade {pkg_name} to {fixed_ver} or later."
                    if fixed_ver
                    else "Review advisory references for patched versions or mitigations."
                )

                findings.append(
                    NormalizedFinding(
                        source_scanner="osv-scanner",
                        rule_id=vuln_id[:255],
                        title=f"{vuln_id}: {pkg_name}@{pkg_version or '*'} — {summary}"[:280],
                        description=details,
                        severity=severity,
                        file_path=source_path,
                        package_name=pkg_name[:255],
                        package_version=pkg_version[:120] if pkg_version else None,
                        fixed_version=fixed_ver,
                        cve_ids=cve_ids,
                        cwe_ids=cwe_ids,
                        evidence_json={
                            "ecosystem": ecosystem,
                            "aliases": aliases,
                            "references": [
                                r.get("url")
                                for r in (vuln.get("references") or [])
                                if isinstance(r, dict)
                            ][:10],
                        },
                        remediation=remediation,
                        raw_source_ref={
                            "format": "osv_json",
                            "result_index": res_idx,
                            "package_index": pkg_idx,
                            "vuln_index": v_idx,
                            "id": vuln_id,
                        },
                        fingerprint=_make_fingerprint(
                            "osv-scanner", vuln_id, pkg_name, pkg_version, source_path
                        ),
                    )
                )
    return findings, packages


def parse_trivy_output(
    payload: dict[str, Any],
) -> tuple[list[NormalizedFinding], list[NormalizedPackage]]:
    """Normalize Trivy JSON (Vulnerabilities, Misconfigurations, Packages) cleanly."""
    findings: list[NormalizedFinding] = []
    packages: list[NormalizedPackage] = []
    seen_pkgs: set[tuple[str, str | None, str | None]] = set()

    for res_idx, result in enumerate(payload.get("Results") or []):
        if not isinstance(result, dict):
            continue
        target = str(result.get("Target") or "") or None
        pkg_type = str(result.get("Type") or "") or None

        for pkg in result.get("Packages") or []:
            if not isinstance(pkg, dict) or not pkg.get("Name"):
                continue
            p_name = str(pkg["Name"])
            p_ver = str(pkg.get("Version") or "") or None
            p_key = (p_name, p_ver, pkg_type)
            if p_key not in seen_pkgs:
                seen_pkgs.add(p_key)
                licenses = pkg.get("Licenses") or []
                packages.append(
                    NormalizedPackage(
                        name=p_name[:255],
                        version=p_ver[:120] if p_ver else None,
                        ecosystem=pkg_type[:64] if pkg_type else None,
                        purl=((pkg.get("Identifier") or {}).get("PURL") or None),
                        license=str(licenses[0])[:120] if licenses else None,
                        source_format="trivy",
                    )
                )

        for v_idx, vuln in enumerate(result.get("Vulnerabilities") or []):
            if not isinstance(vuln, dict):
                continue
            vuln_id = str(vuln.get("VulnerabilityID") or "TRIVY-VULN")
            pkg_name = str(vuln.get("PkgName") or "unknown")
            pkg_version = str(vuln.get("InstalledVersion") or "") or None
            fixed_version = str(vuln.get("FixedVersion") or "") or None
            title = str(vuln.get("Title") or f"{vuln_id} in {pkg_name}")
            desc = str(vuln.get("Description") or title)
            severity = _normalize_severity(str(vuln.get("Severity") or "medium"))
            cve_ids = _extract_cve_ids(vuln_id)
            cwe_ids = _extract_cwe_ids(vuln.get("CweIDs"))
            remediation = (
                f"Upgrade {pkg_name} from {pkg_version or 'current'} to {fixed_version}."
                if fixed_version
                else None
            )
            findings.append(
                NormalizedFinding(
                    source_scanner="trivy",
                    rule_id=vuln_id[:255],
                    title=f"{vuln_id}: {pkg_name}@{pkg_version or '*'} — {title}"[:280],
                    description=desc,
                    severity=severity,
                    file_path=target,
                    package_name=pkg_name[:255],
                    package_version=pkg_version[:120] if pkg_version else None,
                    fixed_version=fixed_version[:120] if fixed_version else None,
                    cve_ids=cve_ids,
                    cwe_ids=cwe_ids,
                    evidence_json={
                        "target": target,
                        "type": pkg_type,
                        "primary_url": vuln.get("PrimaryURL"),
                        "references": (vuln.get("References") or [])[:10],
                    },
                    remediation=remediation,
                    raw_source_ref={
                        "format": "trivy_json",
                        "section": "Vulnerabilities",
                        "result_index": res_idx,
                        "item_index": v_idx,
                        "id": vuln_id,
                    },
                    fingerprint=_make_fingerprint("trivy", vuln_id, pkg_name, pkg_version, target),
                )
            )

        for m_idx, misconf in enumerate(result.get("Misconfigurations") or []):
            if not isinstance(misconf, dict):
                continue
            rule_id = str(misconf.get("ID") or misconf.get("AVDID") or "TRIVY-MISCONF")
            title = str(misconf.get("Title") or rule_id)
            desc = str(misconf.get("Description") or misconf.get("Message") or title)
            severity = _normalize_severity(str(misconf.get("Severity") or "medium"))
            raw_cause = misconf.get("CauseMetadata")
            cause = raw_cause if isinstance(raw_cause, dict) else {}
            start_line = cause.get("StartLine") if isinstance(cause.get("StartLine"), int) else None
            end_line = cause.get("EndLine") if isinstance(cause.get("EndLine"), int) else None
            findings.append(
                NormalizedFinding(
                    source_scanner="trivy",
                    rule_id=rule_id[:255],
                    title=title[:280],
                    description=desc,
                    severity=severity,
                    file_path=target,
                    line_start=start_line,
                    line_end=end_line,
                    evidence_json={
                        "message": misconf.get("Message"),
                        "primary_url": misconf.get("PrimaryURL"),
                    },
                    remediation=str(misconf.get("Resolution") or "") or None,
                    raw_source_ref={
                        "format": "trivy_json",
                        "section": "Misconfigurations",
                        "result_index": res_idx,
                        "item_index": m_idx,
                        "id": rule_id,
                    },
                    fingerprint=_make_fingerprint("trivy-misconf", rule_id, target, start_line),
                )
            )

    return findings, packages


def parse_sbom_packages(payload: dict[str, Any], sbom_format: str) -> list[NormalizedPackage]:
    """Extract normalized component inventory from CycloneDX or SPDX JSON."""
    packages: list[NormalizedPackage] = []
    if sbom_format == "cyclonedx":
        for comp in payload.get("components") or []:
            if not isinstance(comp, dict) or not comp.get("name"):
                continue
            licenses = comp.get("licenses") or []
            lic_name: str | None = None
            if licenses and isinstance(licenses[0], dict):
                lic_obj = licenses[0].get("license") or {}
                lic_name = lic_obj.get("id") or lic_obj.get("name") or licenses[0].get("expression")
            purl = str(comp.get("purl") or "") or None
            ecosystem = (
                purl.split(":")[1].split("/")[0]
                if purl and purl.startswith("pkg:")
                else None
            )
            packages.append(
                NormalizedPackage(
                    name=str(comp["name"])[:255],
                    version=str(comp.get("version") or "")[:120] or None,
                    ecosystem=ecosystem[:64] if ecosystem else None,
                    purl=purl[:500] if purl else None,
                    license=str(lic_name)[:120] if lic_name else None,
                    source_format="cyclonedx",
                )
            )
        return packages

    if sbom_format == "spdx":
        for pkg in payload.get("packages") or []:
            if not isinstance(pkg, dict) or not pkg.get("name"):
                continue
            purl: str | None = None
            for ref in pkg.get("externalRefs") or []:
                if isinstance(ref, dict) and ref.get("referenceType") == "purl":
                    purl = str(ref.get("referenceLocator") or "") or None
                    break
            ecosystem = (
                purl.split(":")[1].split("/")[0]
                if purl and purl.startswith("pkg:")
                else None
            )
            lic = pkg.get("licenseConcluded") or pkg.get("licenseDeclared")
            if lic in ("NOASSERTION", "NONE"):
                lic = None
            packages.append(
                NormalizedPackage(
                    name=str(pkg["name"])[:255],
                    version=str(pkg.get("versionInfo") or "")[:120] or None,
                    ecosystem=ecosystem[:64] if ecosystem else None,
                    purl=purl[:500] if purl else None,
                    license=str(lic)[:120] if lic else None,
                    source_format="spdx",
                )
            )
    return packages
