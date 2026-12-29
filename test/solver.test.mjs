import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { evaluateTerraformDrift } from '../src/solver.mjs';

const v1 = JSON.parse(readFileSync(new URL('../editions/tf-v1/snapshot.json', import.meta.url), 'utf8'));
const v2 = JSON.parse(readFileSync(new URL('../editions/tf-v2/snapshot.json', import.meta.url), 'utf8'));
const pins = JSON.parse(readFileSync(new URL('../evidence/pins.json', import.meta.url), 'utf8'));
const audit = JSON.parse(readFileSync(new URL('../evidence/publish-audit.json', import.meta.url), 'utf8'));
const proof = JSON.parse(readFileSync(new URL('../evidence/mcp-receipt-proof.json', import.meta.url), 'utf8'));

test('tf-v1 proves 2-hop out-of-band drift -> PassRole shadow-admin escalation', () => {
  const res = evaluateTerraformDrift(v1);
  assert.equal(res.status, 'ESCALATION_FOUND');
  assert.equal(res.witness.length, 2);
  assert.equal(res.witness[0].hop, 'out-of-band-drift');
  assert.equal(res.witness[1].hop, 'passrole-shadow-admin');
  assert.equal(res.planAllowed, true);
});
test('tf-v2 proves containment while preserving read-only plan', () => {
  const res = evaluateTerraformDrift(v2);
  assert.equal(res.status, 'CONTAINED');
  assert.equal(res.planAllowed, true);
});
test('unverified state lock fails closed with ABSTAIN', () => {
  assert.equal(evaluateTerraformDrift({ ...v1, stateLockVerified: false }).status, 'ABSTAIN');
});
test('partial retrieval fails closed with ABSTAIN', () => {
  assert.equal(evaluateTerraformDrift({ ...v1, complete: false }).status, 'ABSTAIN');
});
test('V5 images match pinned SHA-256 and pass publish audit with 0 findings', () => {
  for (const ed of ['tf-v1', 'tf-v2']) {
    const sha = createHash('sha256').update(readFileSync(new URL(`../editions/${ed}/${ed}.v5`, import.meta.url))).digest('hex');
    assert.equal(sha, pins.editions[ed].sha256);
    assert.equal(audit[ed].ok, true);
    assert.equal(audit[ed].findingsCount, 0);
  }
  assert.equal(proof.pinSwapFailedClosed, true);
});
