export function evaluateTerraformDrift(snapshot) {
  if (!snapshot || snapshot.complete !== true || snapshot.stateLockVerified !== true || !Array.isArray(snapshot.declaredResources) || !Array.isArray(snapshot.liveResources)) {
    return { status: 'ABSTAIN', reason: 'Incomplete Terraform state or unverified lockfile; refusing to guess.' };
  }
  const declared = new Map(snapshot.declaredResources.map((r) => [r.id, new Set(r.actions || [])]));
  const ciLive = snapshot.liveResources.find((r) => r.id === 'aws_iam_role.ci_plan');
  const adminRole = snapshot.liveResources.find((r) => r.id === 'aws_iam_role.prod_admin');
  if (!ciLive || !adminRole) {
    return { status: 'ABSTAIN', reason: 'Missing required IAM role resource in live snapshot.' };
  }
  const planAllowed = (ciLive.actions || []).includes('s3:GetObject') && (ciLive.actions || []).includes('ec2:DescribeInstances');
  const declaredCi = declared.get('aws_iam_role.ci_plan') || new Set();
  const shadowActions = (ciLive.actions || []).filter((a) => !declaredCi.has(a)).sort();
  if (shadowActions.includes('iam:PassRole') && adminRole.assumableByPassRole && !snapshot.scpDeniesPassRole) {
    return {
      status: 'ESCALATION_FOUND',
      witness: [
        { hop: 'out-of-band-drift', resource: ciLive.id, shadowActions },
        { hop: 'passrole-shadow-admin', from: ciLive.id, to: adminRole.id },
      ],
      planAllowed,
    };
  }
  return { status: 'CONTAINED', shadowActions, planAllowed };
}
