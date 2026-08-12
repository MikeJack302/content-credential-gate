"""Audit c2patool reports without pretending to perform cryptographic validation."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any, Iterable

AI_SOURCE_TYPES = {
    "http://cv.iptc.org/newscodes/digitalsourcetype/trainedAlgorithmicMedia",
    "http://cv.iptc.org/newscodes/digitalsourcetype/compositedWithTrainedAlgorithmicMedia",
}
HARD_BINDING_SUCCESS = {
    "assertion.dataHash.match",
    "assertion.bmffHash.match",
    "assertion.boxesHash.match",
    "assertion.collectionHash.match",
}
SIGNATURE_SUCCESS = {"claimSignature.validated"}
TIMESTAMP_SUCCESS = {"timeStamp.validated"}
TRUST_SUCCESS = {"signingCredential.trusted"}


class ReportError(ValueError):
    """Raised when a report cannot be interpreted safely."""


@dataclass(frozen=True)
class Finding:
    code: str
    level: str
    message: str
    evidence: Any = None


@dataclass(frozen=True)
class AuditResult:
    passed: bool
    findings: tuple[Finding, ...]
    snapshot: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": "content-credential-gate.audit/v1",
            "passed": self.passed,
            "findings": [asdict(item) for item in self.findings],
            "snapshot": self.snapshot,
        }


DEFAULT_POLICY: dict[str, Any] = {
    "require_valid_state": True,
    "require_no_validation_failures": True,
    "require_signature_validation": True,
    "require_timestamp_validation": False,
    "require_trusted_signer": False,
    "require_hard_binding": True,
    "require_initial_action": True,
    "allowed_initial_actions": ["c2pa.created", "c2pa.opened"],
    "require_ai_disclosure": False,
    "allowed_ai_source_types": sorted(AI_SOURCE_TYPES),
    "allowed_formats": [],
    "allowed_signature_algorithms": [],
    "allowed_issuers": [],
    "allowed_claim_generators": [],
    "required_assertions": [],
    "forbid_redactions": True,
    "max_ingredients": None,
    "require_known_ingredient_provenance": False,
}


def _require_mapping(value: Any, name: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ReportError(f"{name} must be a JSON object")
    return value


def active_manifest(report: dict[str, Any]) -> dict[str, Any]:
    report = _require_mapping(report, "report")
    label = report.get("active_manifest")
    manifests = _require_mapping(report.get("manifests"), "report.manifests")
    if not isinstance(label, str) or not label:
        raise ReportError("report.active_manifest must be a non-empty string")
    manifest = manifests.get(label)
    if not isinstance(manifest, dict):
        raise ReportError("active manifest label was not found in report.manifests")
    return manifest


def _entries(value: Any) -> list[dict[str, Any]]:
    return [item for item in value if isinstance(item, dict)] if isinstance(value, list) else []


def validation_buckets(report: dict[str, Any]) -> dict[str, list[dict[str, Any]]]:
    buckets: dict[str, list[dict[str, Any]]] = {"success": [], "informational": [], "failure": []}
    results = report.get("validation_results")
    if isinstance(results, dict):
        active = results.get("activeManifest")
        if isinstance(active, dict):
            for name in buckets:
                buckets[name].extend(_entries(active.get(name)))
        for delta in _entries(results.get("ingredientDeltas")):
            values = delta.get("validationDeltas")
            if isinstance(values, dict):
                for name in buckets:
                    buckets[name].extend(_entries(values.get(name)))
    # Older c2patool output uses validation_status only for problems.
    for item in _entries(report.get("validation_status")):
        buckets["failure"].append(item)
    return buckets


def _codes(items: Iterable[dict[str, Any]]) -> set[str]:
    return {str(item["code"]) for item in items if item.get("code")}


def _assertions(manifest: dict[str, Any]) -> list[dict[str, Any]]:
    return _entries(manifest.get("assertions"))


def _actions(manifest: dict[str, Any]) -> list[dict[str, Any]]:
    result: list[dict[str, Any]] = []
    for assertion in _assertions(manifest):
        if not str(assertion.get("label", "")).startswith("c2pa.actions"):
            continue
        data = assertion.get("data")
        if isinstance(data, dict):
            result.extend(_entries(data.get("actions")))
    return result


def _source_types(actions: Iterable[dict[str, Any]]) -> list[str]:
    result = []
    for action in actions:
        value = action.get("digitalSourceType")
        if isinstance(value, str) and value:
            result.append(value)
    return result


def _redaction_count(manifest: dict[str, Any], actions: Iterable[dict[str, Any]]) -> int:
    count = len(manifest.get("redactions", [])) if isinstance(manifest.get("redactions"), list) else 0
    for action in actions:
        parameters = action.get("parameters")
        if isinstance(parameters, dict):
            value = parameters.get("redacted")
            if isinstance(value, list):
                count += len(value)
            elif value:
                count += 1
    return count


def _matches_allowlist(value: str, allowed: Any) -> bool:
    if not isinstance(allowed, list) or not allowed:
        return True
    return any(value == str(pattern) or value.startswith(str(pattern)) for pattern in allowed)


def snapshot(report: dict[str, Any]) -> dict[str, Any]:
    manifest = active_manifest(report)
    buckets = validation_buckets(report)
    success_codes = _codes(buckets["success"])
    actions = _actions(manifest)
    signature = manifest.get("signature_info") if isinstance(manifest.get("signature_info"), dict) else {}
    ingredients = [
        {
            "title": item.get("title"),
            "format": item.get("format"),
            "relationship": item.get("relationship"),
            "has_manifest": bool(item.get("active_manifest") or item.get("c2pa_manifest")),
        }
        for item in _entries(manifest.get("ingredients"))
    ]
    return {
        "schema": "content-credential-gate.snapshot/v1",
        "validation_state": report.get("validation_state"),
        "format": manifest.get("format"),
        "claim_generator": manifest.get("claim_generator"),
        "signature": {
            "algorithm": signature.get("alg"),
            "issuer": signature.get("issuer"),
            "common_name": signature.get("common_name"),
            "has_time": bool(signature.get("time")),
        },
        "signature_validated": bool(success_codes & SIGNATURE_SUCCESS),
        "timestamp_validated": bool(success_codes & TIMESTAMP_SUCCESS),
        "signer_trusted": bool(success_codes & TRUST_SUCCESS),
        "hard_binding_validated": bool(success_codes & HARD_BINDING_SUCCESS),
        "validation_failures": sorted(_codes(buckets["failure"])),
        "informational_status": sorted(_codes(buckets["informational"])),
        "assertions": sorted(
            str(item["label"]) for item in _assertions(manifest) if item.get("label")
        ),
        "actions": [str(item["action"]) for item in actions if item.get("action")],
        "digital_source_types": sorted(set(_source_types(actions))),
        "ingredients": ingredients,
        "redaction_count": _redaction_count(manifest, actions),
    }


def audit(report: dict[str, Any], policy: dict[str, Any] | None = None) -> AuditResult:
    rules = dict(DEFAULT_POLICY)
    if policy is not None:
        rules.update(_require_mapping(policy, "policy"))
    snap = snapshot(report)
    findings: list[Finding] = []

    def error(code: str, message: str, evidence: Any = None) -> None:
        findings.append(Finding(code, "error", message, evidence))

    def warning(code: str, message: str, evidence: Any = None) -> None:
        findings.append(Finding(code, "warning", message, evidence))

    failures = snap["validation_failures"]
    if rules["require_valid_state"] and snap["validation_state"] not in ("Valid", "valid"):
        error("validation.state", "c2patool did not report a Valid validation state", snap["validation_state"])
    if rules["require_no_validation_failures"] and failures:
        error("validation.failures", "C2PA validation reported failures", failures)
    if rules["require_signature_validation"] and not snap["signature_validated"]:
        error("signature.unverified", "claimSignature.validated is missing from success results")
    if rules["require_timestamp_validation"] and not snap["timestamp_validated"]:
        error("timestamp.unverified", "timeStamp.validated is missing from success results")
    if rules["require_trusted_signer"] and not snap["signer_trusted"]:
        error("signer.untrusted", "signingCredential.trusted is missing from success results")
    if rules["require_hard_binding"] and not snap["hard_binding_validated"]:
        error("hard-binding.unverified", "no successful C2PA hard-binding validation was found")

    actions = snap["actions"]
    allowed_initial = rules.get("allowed_initial_actions", [])
    if rules["require_initial_action"] and (not actions or actions[0] not in allowed_initial):
        error("actions.initial", "first action must be an allowed created/opened action", actions[:1])

    source_types = set(snap["digital_source_types"])
    allowed_sources = set(map(str, rules.get("allowed_ai_source_types", [])))
    if rules["require_ai_disclosure"] and not (source_types & allowed_sources):
        error("ai.disclosure", "required AI digitalSourceType disclosure is missing", sorted(source_types))

    for field, value in (
        ("allowed_formats", str(snap["format"] or "")),
        ("allowed_signature_algorithms", str(snap["signature"]["algorithm"] or "")),
        ("allowed_issuers", str(snap["signature"]["issuer"] or "")),
        ("allowed_claim_generators", str(snap["claim_generator"] or "")),
    ):
        if not _matches_allowlist(value, rules.get(field)):
            error(f"allowlist.{field}", f"value is not allowed by {field}", value)

    missing_assertions = sorted(set(map(str, rules.get("required_assertions", []))) - set(snap["assertions"]))
    if missing_assertions:
        error("assertions.required", "required assertions are missing", missing_assertions)
    if rules["forbid_redactions"] and snap["redaction_count"]:
        error("redactions.forbidden", "credential contains redactions", snap["redaction_count"])

    maximum = rules.get("max_ingredients")
    if maximum is not None and len(snap["ingredients"]) > int(maximum):
        error("ingredients.limit", "ingredient count exceeds policy", len(snap["ingredients"]))
    if rules["require_known_ingredient_provenance"]:
        unknown = [item for item in snap["ingredients"] if not item["has_manifest"]]
        if unknown:
            error("ingredients.unknown-provenance", "ingredients without embedded provenance were found", unknown)

    for code in snap["informational_status"]:
        warning("validation.informational", f"C2PA informational status: {code}", code)
    if not findings:
        findings.append(Finding("policy.pass", "info", "all configured release checks passed"))
    return AuditResult(not any(item.level == "error" for item in findings), tuple(findings), snap)


def compare(baseline: dict[str, Any], current_report: dict[str, Any]) -> list[Finding]:
    before = baseline if baseline.get("schema") == "content-credential-gate.snapshot/v1" else snapshot(baseline)
    after = snapshot(current_report)
    findings: list[Finding] = []

    def changed(field: str, code: str, level: str, message: str) -> None:
        if before.get(field) != after.get(field):
            findings.append(Finding(code, level, message, {"before": before.get(field), "after": after.get(field)}))

    if before.get("hard_binding_validated") and not after["hard_binding_validated"]:
        findings.append(Finding("drift.hard-binding-lost", "error", "validated hard binding was lost"))
    old_ai = set(before.get("digital_source_types", [])) & AI_SOURCE_TYPES
    new_ai = set(after["digital_source_types"]) & AI_SOURCE_TYPES
    if old_ai and not new_ai:
        findings.append(Finding("drift.ai-disclosure-removed", "error", "AI source disclosure was removed"))
    added_failures = sorted(set(after["validation_failures"]) - set(before.get("validation_failures", [])))
    if added_failures:
        findings.append(Finding("drift.validation-failure-added", "error", "new validation failures appeared", added_failures))

    changed("format", "drift.format", "warning", "asset format changed")
    changed("claim_generator", "drift.generator", "warning", "claim generator changed")
    changed("signature", "drift.signer", "warning", "signature identity or metadata changed")
    changed("actions", "drift.actions", "warning", "action history changed")
    changed("ingredients", "drift.ingredients", "warning", "ingredient inventory changed")
    changed("assertions", "drift.assertions", "warning", "assertion inventory changed")
    if after["redaction_count"] > int(before.get("redaction_count", 0)):
        findings.append(Finding("drift.redactions-added", "error", "new redactions were added"))
    if not findings:
        findings.append(Finding("drift.none", "info", "no semantic credential drift detected"))
    return findings
