import json
from pathlib import Path


def main() -> None:
    policy_path = Path("policies/rbi_recovery_v1.json")
    policy = json.loads(policy_path.read_text(encoding="utf-8"))
    print(f"[auditor] loaded policy={policy['policy_version']} rules={len(policy['rules'])}")
    print("[auditor] stub run complete.")


if __name__ == "__main__":
    main()