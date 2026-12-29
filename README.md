# Terraform State Drift & Shadow Admin Escalation Replay Pack (Lane 3)

Deterministic Terraform IaC drift & shadow-admin privilege escalation solver & dual-edition Knolo V5 Knowledge Pack (Apache-2.0, Lane 3 for HiveForensics-AI/knolo-core#294).

## What it includes
- Dual-edition real Knolo V5 Knowledge Images (`editions/tf-v1/tf-v1.v5` and `editions/tf-v2/tf-v2.v5`) audited with `checkKnowledgePublishV5({ license: 'Apache-2.0' })` (**0 findings**).
- Deterministic zero-dependency solver (`src/solver.mjs`) proving vulnerability witness in `tf-v1`, containment in `tf-v2`, and fail-closed `ABSTAIN` on incomplete snapshots.
- Live `@knolo/mcp@0.2.6` stdio `qr_` receipt verification & pin-swap fail-closed proof (`evidence/mcp-receipt-proof.json`).

## Verify locally
```bash
npm test
```

## Receipt integrity
A receipt is an integrity check. It does not mean a claim is proven.

## License
Apache-2.0
