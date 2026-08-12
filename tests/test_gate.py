from __future__ import annotations

import copy
import json
import tempfile
import unittest
from pathlib import Path

from content_credential_gate.cli import main
from content_credential_gate.gate import ReportError, active_manifest, audit, compare, snapshot, validation_buckets


ROOT = Path(__file__).resolve().parents[1]
GOOD = json.loads((ROOT / "examples" / "report_good.json").read_text(encoding="utf-8"))
BAD = json.loads((ROOT / "examples" / "report_bad.json").read_text(encoding="utf-8"))
POLICY = json.loads((ROOT / "examples" / "policy.json").read_text(encoding="utf-8"))


class StructureTests(unittest.TestCase):
    def test_active_manifest(self):
        self.assertEqual(active_manifest(GOOD)["title"], "figure-3.png")

    def test_missing_active_label(self):
        report = copy.deepcopy(GOOD)
        report.pop("active_manifest")
        with self.assertRaises(ReportError):
            active_manifest(report)

    def test_unknown_active_label(self):
        report = copy.deepcopy(GOOD)
        report["active_manifest"] = "missing"
        with self.assertRaises(ReportError):
            active_manifest(report)

    def test_invalid_manifests(self):
        with self.assertRaises(ReportError):
            active_manifest({"active_manifest": "x", "manifests": []})

    def test_ingredient_failures_collected(self):
        report = copy.deepcopy(GOOD)
        report["validation_results"]["ingredientDeltas"][0]["validationDeltas"]["failure"] = [{"code": "ingredient.bad"}]
        self.assertEqual(validation_buckets(report)["failure"][0]["code"], "ingredient.bad")

    def test_legacy_status_is_failure(self):
        report = copy.deepcopy(GOOD)
        report.pop("validation_results")
        report["validation_status"] = [{"code": "legacy.problem"}]
        self.assertEqual(validation_buckets(report)["failure"][0]["code"], "legacy.problem")


class SnapshotTests(unittest.TestCase):
    def setUp(self):
        self.snap = snapshot(GOOD)

    def test_schema(self):
        self.assertEqual(self.snap["schema"], "content-credential-gate.snapshot/v1")

    def test_signature(self):
        self.assertTrue(self.snap["signature_validated"])
        self.assertEqual(self.snap["signature"]["algorithm"], "Ed25519")

    def test_timestamp(self):
        self.assertTrue(self.snap["timestamp_validated"])

    def test_trust(self):
        self.assertTrue(self.snap["signer_trusted"])

    def test_hard_binding(self):
        self.assertTrue(self.snap["hard_binding_validated"])

    def test_actions(self):
        self.assertEqual(self.snap["actions"], ["c2pa.created", "c2pa.edited"])

    def test_ai_source(self):
        self.assertIn("trainedAlgorithmicMedia", self.snap["digital_source_types"][0])

    def test_ingredient(self):
        self.assertTrue(self.snap["ingredients"][0]["has_manifest"])


class AuditTests(unittest.TestCase):
    def test_good_strict_policy_passes(self):
        self.assertTrue(audit(GOOD, POLICY).passed)

    def test_bad_fails(self):
        result = audit(BAD, POLICY)
        self.assertFalse(result.passed)
        self.assertGreaterEqual(len(result.findings), 8)

    def assertFailsWith(self, field, value, code):
        policy = copy.deepcopy(POLICY)
        policy[field] = value
        result = audit(GOOD, policy)
        self.assertFalse(result.passed)
        self.assertIn(code, {item.code for item in result.findings})

    def test_format_allowlist(self):
        self.assertFailsWith("allowed_formats", ["image/jpeg"], "allowlist.allowed_formats")

    def test_algorithm_allowlist(self):
        self.assertFailsWith("allowed_signature_algorithms", ["Ps256"], "allowlist.allowed_signature_algorithms")

    def test_issuer_allowlist(self):
        self.assertFailsWith("allowed_issuers", ["Other CA"], "allowlist.allowed_issuers")

    def test_generator_prefix_allowlist(self):
        self.assertFailsWith("allowed_claim_generators", ["other/"], "allowlist.allowed_claim_generators")

    def test_required_assertion(self):
        self.assertFailsWith("required_assertions", ["org.example.missing"], "assertions.required")

    def test_ingredient_limit(self):
        self.assertFailsWith("max_ingredients", 0, "ingredients.limit")

    def test_missing_ai_disclosure(self):
        report = copy.deepcopy(GOOD)
        del report["manifests"][report["active_manifest"]]["assertions"][0]["data"]["actions"][0]["digitalSourceType"]
        self.assertIn("ai.disclosure", {f.code for f in audit(report, POLICY).findings})

    def test_wrong_initial_action(self):
        report = copy.deepcopy(GOOD)
        report["manifests"][report["active_manifest"]]["assertions"][0]["data"]["actions"][0]["action"] = "c2pa.edited"
        self.assertIn("actions.initial", {f.code for f in audit(report, POLICY).findings})

    def test_redaction(self):
        report = copy.deepcopy(GOOD)
        report["manifests"][report["active_manifest"]]["redactions"] = ["secret"]
        self.assertIn("redactions.forbidden", {f.code for f in audit(report, POLICY).findings})

    def test_unknown_ingredient(self):
        report = copy.deepcopy(GOOD)
        del report["manifests"][report["active_manifest"]]["ingredients"][0]["active_manifest"]
        self.assertIn("ingredients.unknown-provenance", {f.code for f in audit(report, POLICY).findings})

    def test_informational_is_warning_not_failure(self):
        report = copy.deepcopy(GOOD)
        report["validation_results"]["activeManifest"]["informational"] = [{"code": "timeStamp.untrusted"}]
        result = audit(report, POLICY)
        self.assertTrue(result.passed)
        self.assertIn("validation.informational", {f.code for f in result.findings})

    def test_default_policy_does_not_require_ai(self):
        report = copy.deepcopy(GOOD)
        report["manifests"][report["active_manifest"]]["assertions"][0]["data"]["actions"][0].pop("digitalSourceType")
        self.assertTrue(audit(report).passed)


class DriftTests(unittest.TestCase):
    def test_no_drift(self):
        self.assertEqual(compare(snapshot(GOOD), GOOD)[0].code, "drift.none")

    def test_accepts_raw_baseline(self):
        self.assertEqual(compare(GOOD, GOOD)[0].code, "drift.none")

    def mutate(self, callback):
        report = copy.deepcopy(GOOD)
        callback(report["manifests"][report["active_manifest"]], report)
        return {item.code: item for item in compare(snapshot(GOOD), report)}

    def test_hard_binding_loss(self):
        result = self.mutate(lambda manifest, report: report["validation_results"]["activeManifest"].update(success=[{"code": "claimSignature.validated"}]))
        self.assertEqual(result["drift.hard-binding-lost"].level, "error")

    def test_ai_disclosure_removed(self):
        result = self.mutate(lambda manifest, report: manifest["assertions"][0]["data"]["actions"][0].pop("digitalSourceType"))
        self.assertEqual(result["drift.ai-disclosure-removed"].level, "error")

    def test_validation_failure_added(self):
        result = self.mutate(lambda manifest, report: report["validation_results"]["activeManifest"]["failure"].append({"code": "assertion.dataHash.mismatch"}))
        self.assertEqual(result["drift.validation-failure-added"].level, "error")

    def test_signer_changed(self):
        result = self.mutate(lambda manifest, report: manifest["signature_info"].update(issuer="Other CA"))
        self.assertEqual(result["drift.signer"].level, "warning")

    def test_generator_changed(self):
        result = self.mutate(lambda manifest, report: manifest.update(claim_generator="new/1"))
        self.assertIn("drift.generator", result)

    def test_ingredients_changed(self):
        result = self.mutate(lambda manifest, report: manifest.update(ingredients=[]))
        self.assertIn("drift.ingredients", result)

    def test_redactions_added(self):
        result = self.mutate(lambda manifest, report: manifest.update(redactions=["x"]))
        self.assertEqual(result["drift.redactions-added"].level, "error")


class CliTests(unittest.TestCase):
    def test_audit_good_exit_zero(self):
        self.assertEqual(main(["audit", str(ROOT / "examples/report_good.json"), "--policy", str(ROOT / "examples/policy.json")]), 0)

    def test_audit_bad_exit_two(self):
        self.assertEqual(main(["audit", str(ROOT / "examples/report_bad.json"), "--policy", str(ROOT / "examples/policy.json")]), 2)

    def test_snapshot_output(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "snapshot.json"
            self.assertEqual(main(["snapshot", str(ROOT / "examples/report_good.json"), "-o", str(output)]), 0)
            self.assertEqual(json.loads(output.read_text(encoding="utf-8"))["schema"], "content-credential-gate.snapshot/v1")

    def test_input_error_exit_three(self):
        self.assertEqual(main(["audit", "does-not-exist.json"]), 3)

    def test_windows_powershell_utf8_bom(self):
        with tempfile.TemporaryDirectory() as directory:
            report = Path(directory) / "report.json"
            report.write_text(json.dumps(GOOD), encoding="utf-8-sig")
            self.assertEqual(main(["audit", str(report)]), 0)


if __name__ == "__main__":
    unittest.main()
