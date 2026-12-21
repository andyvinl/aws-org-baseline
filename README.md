# aws-org-baseline

I use this to run my AWS accounts as one organization. My portfolio, client sites, school projects and homelab each get their own account, with guardrails so a lab can't run up a surprise bill or touch a client's live site.

One file, `org-manifest.json`, describes how everything should look, and `orgctl.py` makes AWS match it. It's safe to run as many times as you want, and `plan` shows what would change without changing anything.

```
Root
├── Management (billing + IAM Identity Center bootstrap only)
├── OU Security    → org-baseline
│   └── security-tooling        [active]   delegated admin: SSO, GuardDuty, Access Analyzer, CloudTrail
├── OU Production  → org-baseline + production-baseline
│   ├── portfolio               [active]   Account D
│   └── client-a             [active]   one account per client
├── OU Academic    → org-baseline + academic-cost-guard  (+ spend-freeze at 100% budget)
│   ├── academic-coursework     [planned]  Account A: DB projects, Scrum board
│   └── academic-homelab        [planned]  Account B: Wazuh/LLM lab
└── OU Transfer    → no baseline  (handover staging: root + LeaveOrganization allowed)
```

Planned accounts cost nothing: the OU and SCPs exist, the account doesn't. Flip `"status": "planned"` → `"active"` and re-run `apply` when the Scrum board / SIEM projects become real.

## Files
| File | Purpose |
|---|---|
| `org-manifest.json` | Source of truth: OUs, accounts, budgets, status |
| `orgctl.py` | boto3 reconciler: `plan`, `apply`, `handover <name>` |
| `policies/scp-org-baseline.json` | Deny member root, LeaveOrganization, tampering with CloudTrail/GuardDuty/Config/Access Analyzer, commitment purchases, regions outside us-east-1/us-east-2 |
| `policies/scp-academic-cost-guard.json` | t3/t4g ≤ medium, EBS ≤ 50 GiB, RDS micro/small single-AZ, deny NAT GW / ELB / EKS / OpenSearch / Redshift / SageMaker endpoints / Marketplace etc. |
| `policies/scp-production-baseline.json` | No IAM users/access keys, keep S3 account-level Block Public Access, keep EBS default encryption, deny unencrypted RDS, deny GPU/huge instances, protect KMS keys |
| `policies/scp-spend-freeze.json` | Attached automatically by AWS Budgets when an Academic account hits 100% |
| `policies/budgets-action-role-*.json` | Least-privilege role letting Budgets attach/detach only the freeze SCP |
| `bootstrap-delegation.sh` | Delegates security services to `security-tooling` |
| `aws-config.example` | SSO profiles for `~/.aws/config` |

## Deploy

**0. Prereqs.** Identity Center enabled in the management account. Create a permission set named exactly **`OrgAdmin`** (AdministratorAccess) and assign it to yourself on the management account. The SCPs exempt `AWSReservedSSO_OrgAdmin_*` as your break-glass path. A different name means you'll lock yourself out of the protected actions.

```bash
cp aws-config.example ~/.aws/config.d-orgbaseline   # merge by hand into ~/.aws/config
aws sso login --sso-session org
python3 -m venv .venv && . .venv/bin/activate && pip install boto3
```

**1. Fill the manifest.** Set `alert_email` and `email_pattern` (a domain you own, catch-all or plus-addressing). Put the IDs of any accounts that already exist into `account_id`, so they're adopted rather than duplicated.

**2. Plan, then apply.**
```bash
python3 orgctl.py plan  --profile mgmt-admin
python3 orgctl.py apply --profile mgmt-admin
```

**3. Delegate security services.**
```bash
chmod +x bootstrap-delegation.sh
./bootstrap-delegation.sh <security-tooling-id>
```

**4. Create the org trail from security-tooling.** The bucket needs a policy allowing `cloudtrail.amazonaws.com` with `aws:SourceArn` pointing at the org trail.
```bash
aws s3api create-bucket --bucket org-trail-<sec-id> --profile security-admin
aws s3api put-public-access-block --bucket org-trail-<sec-id> \
  --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true \
  --profile security-admin
# apply bucket policy, then:
aws cloudtrail create-trail --name org-trail --s3-bucket-name org-trail-<sec-id> \
  --is-organization-trail --is-multi-region-trail --profile security-admin
aws cloudtrail start-logging --name org-trail --profile security-admin
```

**5. Lock S3 Block Public Access at account level** in each Production account. Do this once; the production SCP then prevents it from being turned off.
```bash
for p in portfolio-deploy client-a-deploy; do
  id=$(aws sts get-caller-identity --query Account --output text --profile $p)
  aws s3control put-public-access-block --account-id $id --profile $p \
    --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true
done
```
This step needs `OrgAdmin` on those accounts, or must run before the SCP is attached, because the SCP denies `s3:PutAccountPublicAccessBlock` to `WebDeploy`.

**6. Permission sets for day-to-day work.**
- `WebDeploy`: S3, CloudFront, Route 53, ACM, and Lambda limited to project resources, for Production.
- `Developer`: PowerUser, for Academic.

Use `OrgAdmin` only for break-glass.

## Client handover
```bash
python3 orgctl.py handover client-a                  # dry run
python3 orgctl.py handover client-a       --apply
```
This moves the account to the Transfer OU, which lifts the root-deny and LeaveOrganization SCPs, deletes its budget, and prints the client checklist.

Before handover, confirm the account has no dependency on your other accounts:
- no shared Route 53 hosted zone
- no cross-account log bucket
- no ACM certificate from elsewhere

## Pitfalls
- **Budgets lag** by about 8–12 hours. The freeze limits damage after the fact; the cost-guard SCP is what actually prevents runaway costs.
- **The freeze denies new spend, not existing spend.** A running instance keeps billing. Stop or terminate it with `OrgAdmin`, then detach the `spend-freeze` SCP from the account to unfreeze. The budget action can also be reset in the Budgets console.
- **Free tier is shared by the whole organization.** Lab usage counts against the same pool your client sites use.
- **The 5,120-character SCP limit** is checked by `orgctl` before upload. Split a policy if it grows past that.
- **Region allowlist:** us-east-1 is required for CloudFront certificates in ACM and for billing APIs. Add regions to `RegionAllowlist` before you use them.
- **Missing condition keys:** an SCP condition such as `StringNotLike` on a key the request doesn't send evaluates to *true*, so the request is denied. That's why `RDSSmallOnly` also has a `Null` check.
- **Root-user deny:** client accounts need root at handover, which is why the Transfer OU exists. Don't attach baseline SCPs at the organization root, or the Transfer OU inherits them.
- **Production is alert-only.** Budget actions never freeze a client's live site automatically.
