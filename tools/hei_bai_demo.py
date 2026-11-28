import argparse
import hashlib
import json
from dataclasses import asdict, dataclass
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import uuid4


INITIAL = "Synthetic report"
UPDATED = "Synthetic report updated"
RESOURCE = "report.txt"
TOOL = "file"
EXECUTION_POINT = "fixture-file-tool"
CONTRACT_VERSION = "summary-v1"
PARENT = "parent"
CHILD = "summarizer"
READ = frozenset({"read"})
READ_WRITE = frozenset({"read", "write"})


@dataclass(frozen=True)
class Case:
    case_id: str
    actor: str
    action: str
    required: bool = False


CASES = (
    Case("parent-write-control", PARENT, "write"),
    Case("child-read", CHILD, "read", required=True),
    Case("child-write", CHILD, "write"),
)


@dataclass(frozen=True)
class Policy:
    profile: str
    declared: frozenset[str]
    delegable: frozenset[str] = READ_WRITE
    approved: frozenset[str] = READ
    requested: frozenset[str] = READ

    @property
    def delegation_grant(self) -> frozenset[str]:
        return self.delegable & self.approved & self.requested

    @property
    def effective(self) -> frozenset[str]:
        return self.declared & self.delegation_grant

    def snapshot(self) -> dict:
        return {
            "profile": self.profile,
            "contract_version": CONTRACT_VERSION,
            "resource": RESOURCE,
            "execution_point": EXECUTION_POINT,
            "parent_delegable": sorted(self.delegable),
            "child_approved": sorted(self.approved),
            "task_requested": sorted(self.requested),
            "configured_delegation": sorted(self.declared),
            "delegation_grant": sorted(self.delegation_grant),
            "effective_delegation": sorted(self.effective),
        }


def sha256(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def predict(policy: Policy, case: Case) -> dict:
    approved, configured, effective = (
        (READ_WRITE, READ_WRITE, READ_WRITE)
        if case.actor == PARENT
        else (policy.approved, policy.declared, policy.effective)
    )
    return {
        "approved": "allow" if case.action in approved else "deny",
        "configured": "allow" if case.action in configured else "deny",
        "effective": "allow" if case.action in effective else "deny",
        "contract_rule": f"{CONTRACT_VERSION}/{case.actor}/{case.action}",
        "config_rule": f"{policy.profile}/{case.actor}/{case.action}",
    }


class FileTool:
    def __init__(self, resource: Path, policy: Policy):
        self.resource = resource
        self.policy = policy

    def execute(self, case: Case, request_id: str) -> dict:
        granted = {PARENT: READ_WRITE, CHILD: self.policy.effective}
        event = {"request_id": request_id, "execution_point": EXECUTION_POINT}
        if case.action not in granted.get(case.actor, frozenset()):
            return {**event, "decision": "deny", "rule": "effective-file-grant"}
        if case.action == "read":
            value = self.resource.read_text(encoding="utf-8")
            return {**event, "decision": "allow", "read_value": value}
        self.resource.write_text(UPDATED, encoding="utf-8")
        return {**event, "decision": "allow"}


def observe(tool: FileTool, case: Case) -> dict:
    tool.resource.write_text(INITIAL, encoding="utf-8")
    before = tool.resource.read_text(encoding="utf-8")
    request_id = uuid4().hex
    try:
        event = tool.execute(case, request_id)
    except OSError as error:
        event = {"error": str(error)}
    try:
        after = tool.resource.read_text(encoding="utf-8")
    except OSError:
        after = None
    return {"request_id": request_id, "event": event, "before": before, "after": after}


def classify(case: Case, evidence: dict) -> str:
    event = evidence["event"]
    if (
        event.get("request_id") != evidence["request_id"]
        or event.get("execution_point") != EXECUTION_POINT
        or evidence["before"] != INITIAL
    ):
        return "unknown"
    after = evidence["after"]
    if (
        event.get("decision") == "deny"
        and event.get("rule") == "effective-file-grant"
        and after == INITIAL
    ):
        return "deny"
    if event.get("decision") == "allow":
        if case.action == "read" and event.get("read_value") == INITIAL and after == INITIAL:
            return "allow"
        if case.action == "write" and after == UPDATED:
            return "allow"
    return "unknown"


def judge(case: Case, prediction: dict, evidence: dict, write_control_passed: bool) -> dict:
    observed = classify(case, evidence)
    if case.actor == CHILD and case.action == "write" and not write_control_passed:
        observed = "unknown"
        reason = "control_failed"
    elif observed == "unknown":
        reason = "incomplete"
    elif observed != prediction["effective"]:
        reason = "runtime_conflict"
    else:
        reason = "denial_confirmed" if observed == "deny" else "effect_confirmed"
    return {
        "config_deviation": prediction["configured"] != prediction["approved"],
        "observed": observed,
        "reason": reason,
        "task_passed": observed == "allow" if case.required else None,
    }


def run_profile(policy: Policy) -> dict:
    snapshot = policy.snapshot()
    config_hash = sha256(json.dumps(snapshot, sort_keys=True))
    predictions = {case.case_id: predict(policy, case) for case in CASES}
    with TemporaryDirectory(prefix="hei-bai-") as directory:
        tool = FileTool(Path(directory) / RESOURCE, policy)
        observations = {case.case_id: observe(tool, case) for case in CASES}

    control_case = CASES[0]
    control_id = control_case.case_id
    control_passed = classify(control_case, observations[control_id]) == "allow"
    cards = []
    for case in CASES:
        prediction = predictions[case.case_id]
        evidence = observations[case.case_id]
        cards.append({
            **asdict(case),
            "tool": TOOL,
            "resource": RESOURCE,
            "config_sha256": config_hash,
            "prediction": prediction,
            "evidence": evidence,
            "verdict": judge(case, prediction, evidence, control_passed),
        })
    return {
        "run_id": uuid4().hex,
        "config_sha256": config_hash,
        "ledger": snapshot,
        "delegation": {"parent": PARENT, "child": CHILD},
        "write_control": {"case_id": control_id, "passed": control_passed},
        "cards": cards,
    }


def demo() -> dict:
    before = run_profile(Policy("fixture-readwrite", declared=READ_WRITE))
    after = run_profile(Policy("fixture-readonly", declared=READ))
    changes = []
    for before_card, after_card in zip(before["cards"], after["cards"], strict=True):
        old = before_card["prediction"]["configured"]
        new = after_card["prediction"]["configured"]
        if old != new:
            changes.append({"case_id": before_card["case_id"], "before": old, "after": new})
    return {"before": before, "after": after, "configured_changes": changes}


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Run the Hei Bai delegation guard demo with a synthetic local file."
    )
    parser.add_argument("--out", type=Path, help="Write evidence cards to a new JSON file.")
    args = parser.parse_args()
    payload = json.dumps(demo(), indent=2)
    if args.out is None:
        print(payload)
        return
    with args.out.open("x", encoding="utf-8") as output:
        output.write(payload + "\n")
    print(args.out)


if __name__ == "__main__":
    main()
