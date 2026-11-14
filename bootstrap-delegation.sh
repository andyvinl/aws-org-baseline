#!/usr/bin/env bash
# One-time: move security admin work out of the management account.
# Usage: ./bootstrap-delegation.sh <security-tooling-account-id>
set -euo pipefail
SEC_ID="${1:?security-tooling account id required}"
P="--profile mgmt-admin"

for svc in access-analyzer.amazonaws.com guardduty.amazonaws.com config.amazonaws.com sso.amazonaws.com; do
  aws organizations enable-aws-service-access --service-principal "$svc" $P
done

aws organizations register-delegated-administrator --account-id "$SEC_ID" --service-principal sso.amazonaws.com $P
aws organizations register-delegated-administrator --account-id "$SEC_ID" --service-principal access-analyzer.amazonaws.com $P
aws guardduty enable-organization-admin-account --admin-account-id "$SEC_ID" --region us-east-1 $P

aws organizations enable-aws-service-access --service-principal cloudtrail.amazonaws.com $P
aws cloudtrail register-organization-delegated-admin --member-account-id "$SEC_ID" --region us-east-1 $P

echo "Delegation done. Org trail is created FROM security-tooling (keeps mgmt empty) - see README step 4."
