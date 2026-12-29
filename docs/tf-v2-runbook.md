# Terraform Drift Snapshot — tf-v2 (Hardened)

Live AWS state reconciled to Terraform state (`drifted: false`), `iam:PassRole` removed, and SCP guardrail enforces deny on `iam:PassRole` while preserving read-only `terraform plan`.
