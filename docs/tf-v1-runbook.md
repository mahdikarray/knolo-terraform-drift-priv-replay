# Terraform Drift Snapshot — tf-v1 (Vulnerable)

Out-of-band console drift added `iam:PassRole` and `s3:PutBucketPolicy` to `aws_iam_role.ci_plan` without updating Terraform state, and no SCP denies `iam:PassRole` to `prod_admin`.
