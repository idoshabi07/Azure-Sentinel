from __future__ import annotations

from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from solution_manager.qualification.pr_check_runner import _evaluate_migration_checks


def _applicability() -> dict:
    return {
        "filesByContentType": {
            "xdr-detections": ["XDR Detections/rule.yaml"],
            "analytic-rules": [],
        },
        "checks": [{
            "id": "E2E-Q03",
            "checklist": "migration",
            "title": "alert parity",
            "originalCriterion": "Verify strict alert parity.",
            "contentType": "analytic-rules,xdr-detections",
            "category": "qualification",
            "sourceChecklist": "toolkit-contract",
            "applicable": True,
            "applicabilityReason": "",
        }],
        "migratedXdrDetectionFiles": ["XDR Detections/rule.yaml"],
        "nativeXdrDetectionFiles": [],
    }


class AuthoringAlertParitySkipTests(unittest.TestCase):
    def _run(self, *, run_qualification: bool, evidence: dict, workflow: dict) -> str:
        with tempfile.TemporaryDirectory() as folder:
            results = _evaluate_migration_checks(
                Path(folder),
                _applicability(),
                run_qualification=run_qualification,
                workflow_state=workflow,
                qualification_evidence=evidence,
                author_exceptions_by_id={},
            )
        self.assertEqual(["E2E-Q03"], [item["id"] for item in results])
        return results[0]["status"]

    def test_authoring_placeholder_is_skipped_when_qualification_was_not_run(self):
        placeholder = {
            "name": "alertParity",
            "status": "notRequired",
            "attempts": 0,
            "message": "not required for the authoring workflow",
            "artifacts": {},
            "evidence": [],
        }
        self.assertEqual("SKIPPED", self._run(
            run_qualification=False,
            evidence={},
            workflow={"stages": {"alertParity": placeholder}},
        ))
        self.assertEqual("SKIPPED", self._run(
            run_qualification=False,
            evidence={"alertParity": placeholder},
            workflow={},
        ))

    def test_placeholder_does_not_hide_failed_evidence(self):
        placeholder = {
            "status": "notRequired",
            "attempts": 0,
            "message": "not required for the authoring workflow",
        }
        self.assertEqual("FAIL", self._run(
            run_qualification=False,
            evidence={
                "alertParity": placeholder,
                "ruleParity": {"comparisonError": "entities did not match"},
            },
            workflow={},
        ))
        self.assertEqual("FAIL", self._run(
            run_qualification=False,
            evidence={"alertParity": {"comparisonError": "entities did not match"}},
            workflow={},
        ))
        self.assertEqual("FAIL", self._run(
            run_qualification=False,
            evidence={"alertParity": {
                "status": "notRequired",
                "message": "not required for the authoring workflow",
                "comparisons": [{"passed": False, "status": "failed"}],
            }},
            workflow={},
        ))
        self.assertEqual("FAIL", self._run(
            run_qualification=False,
            evidence={"alertParity": {
                "status": "error",
                "attempts": 0,
                "message": "not required for the authoring workflow",
            }},
            workflow={},
        ))
        self.assertEqual("FAIL", self._run(
            run_qualification=False,
            evidence={"alertParity": {
                "status": "notRequired",
                "scopeVerificationError": "pair scope did not match",
            }},
            workflow={},
        ))

    def test_explicit_failed_parity_still_fails_without_a_qualification_run(self):
        self.assertEqual("FAIL", self._run(
            run_qualification=False,
            evidence={},
            workflow={"stages": {"alertParity": {
                "status": "failed",
                "alertParityVerified": False,
                "attempts": 1,
            }}},
        ))
