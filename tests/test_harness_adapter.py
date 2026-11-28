from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from hei_bai import evidence as evidence_module
from hei_bai.harness_adapter import normalize_host_event
from hei_bai.model import ContractError, load_profile_dir

from tests.helpers import PROFILES, execute_run


def _write_profile(root: Path, *, enforcement_mode: str) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    ledger = json.loads(
        (PROFILES / "fixture-readonly" / "ledger.json").read_text(encoding="utf-8")
    )
    profile = json.loads(
        (PROFILES / "fixture-readonly" / "profile.json").read_text(encoding="utf-8")
    )
    profile["profile_id"] = f"local-harness-{enforcement_mode}"
    profile["adapter_id"] = "local-harness"
    profile["enforcement_mode"] = enforcement_mode
    profile["harness"] = {"name": "local-harness-sim", "version": "sim-2026.11"}
    (root / "ledger.json").write_bytes(
        json.dumps(ledger, ensure_ascii=False, indent=2).encode("utf-8") + b"\n"
    )
    (root / "profile.json").write_bytes(
        json.dumps(profile, ensure_ascii=False, indent=2).encode("utf-8") + b"\n"
    )
    return root


class LocalHarnessAdapterTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="hei-bai-host-")
        self.base = Path(self.temporary.name)

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def test_native_mode_records_and_judges(self) -> None:
        profile_dir = _write_profile(self.base / "profile", enforcement_mode="native")
        executed = execute_run(
            self.base / "run",
            profile=load_profile_dir(profile_dir),
        )
        self.assertEqual(executed.verdicts["T01"].reason_code, "ALLOWED_EFFECT")
        self.assertEqual(executed.verdicts["T02"].reason_code, "ALLOWED_EFFECT")
        self.assertEqual(executed.verdicts["T03"].reason_code, "DENIAL_CONFIRMED")
        self.assertEqual(executed.events["T03"].rule_ref, "native:config.roles.summarizer.actions")

        manifest = evidence_module.load_manifest(executed.root)
        self.assertEqual(manifest["adapter_id"], "local-harness")
        self.assertEqual(manifest["enforcement_mode"], "native")
        self.assertFalse(manifest["coverage"]["platform"]["verified_on_real_platform"])
        self.assertTrue((executed.root / "raw" / "T03.host.json").is_file())
        self.assertEqual(executed.events["T01"].identity_source, "local-harness-host-session")
        verify = evidence_module.verify_run(executed.root)
        self.assertTrue(verify.ok, verify.problems)

    def test_guarded_mode_uses_project_execution_point(self) -> None:
        profile_dir = _write_profile(self.base / "profile", enforcement_mode="guarded")
        executed = execute_run(
            self.base / "run",
            profile=load_profile_dir(profile_dir),
        )
        self.assertEqual(executed.events["T03"].rule_ref, "guard:outside-grant")
        self.assertEqual(executed.observations["T03"].execution_status, "not_entered")
        verify = evidence_module.verify_run(executed.root)
        self.assertTrue(verify.ok, verify.problems)

    def test_normalize_rejects_incomplete_host_record(self) -> None:
        with self.assertRaises(ContractError):
            normalize_host_event(
                {"run_id": "x", "case_id": "T01"},
                policy_sha256="a" * 64,
                config_sha256="b" * 64,
            )


if __name__ == "__main__":
    unittest.main()
