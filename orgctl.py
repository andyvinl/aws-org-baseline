#!/usr/bin/env python3
"""orgctl - reconcile AWS Organizations with org-manifest.json.

Run from the MANAGEMENT account via SSO:
    aws sso login --profile mgmt-admin
    python3 orgctl.py plan                      # dry run (default)
    python3 orgctl.py apply                     # make changes
    python3 orgctl.py handover client-client-a --apply

Only 'active' accounts are created. 'planned' accounts get their OU + SCPs
but no account, so nothing is billed until the project is real.
"""
import argparse
import json
import sys
import time
from pathlib import Path

import boto3
from botocore.exceptions import ClientError

ROOT = Path(__file__).resolve().parent
POLICY_DIR = ROOT / "policies"
SCP_MAX_CHARS = 5120
FREEZE_SCP = "spend-freeze"
BUDGET_ROLE = "OrgBudgetsActionRole"


class OrgCtl:
    def __init__(self, profile, manifest_path, apply):
        self.s = boto3.Session(profile_name=profile)
        self.org = self.s.client("organizations")
        self.budgets = self.s.client("budgets", region_name="us-east-1")
        self.iam = self.s.client("iam")
        self.m = json.loads(Path(manifest_path).read_text())
        self.apply = apply
        self.mgmt_id = self.s.client("sts").get_caller_identity()["Account"]
        self.root_id = self.org.list_roots()["Roots"][0]["Id"]

    # ---------- helpers ----------
    def log(self, action, msg):
        tag = "APPLY" if self.apply else "PLAN "
        print(f"[{tag}] {action:<10} {msg}")

    def _paginate(self, method, key, **kw):
        for page in self.org.get_paginator(method).paginate(**kw):
            yield from page[key]

    def load_scp(self, name):
        doc = json.loads((POLICY_DIR / f"scp-{name}.json").read_text())
        body = json.dumps(doc, separators=(",", ":"))
        if len(body) > SCP_MAX_CHARS:
            sys.exit(f"SCP {name} is {len(body)} chars (> {SCP_MAX_CHARS}); split it.")
        return body

    # ---------- org setup ----------
    def ensure_scp_enabled(self):
        root = self.org.list_roots()["Roots"][0]
        enabled = {p["Type"] for p in root.get("PolicyTypes", []) if p["Status"] == "ENABLED"}
        if "SERVICE_CONTROL_POLICY" not in enabled:
            self.log("enable", "SCP policy type on root")
            if self.apply:
                self.org.enable_policy_type(RootId=self.root_id, PolicyType="SERVICE_CONTROL_POLICY")

    def ensure_ous(self):
        existing = {ou["Name"]: ou["Id"] for ou in
                    self._paginate("list_organizational_units_for_parent", "OrganizationalUnits", ParentId=self.root_id)}
        self.ou_ids = {}
        for name in self.m["ous"]:
            if name in existing:
                self.ou_ids[name] = existing[name]
            else:
                self.log("create-ou", name)
                self.ou_ids[name] = (self.org.create_organizational_unit(ParentId=self.root_id, Name=name)
                                     ["OrganizationalUnit"]["Id"] if self.apply else f"<new:{name}>")

    def ensure_scps(self):
        names = set(self.m["baseline_scps"]) | {FREEZE_SCP}
        for ou in self.m["ous"].values():
            names |= set(ou["scps"])
        existing = {p["Name"]: p["Id"] for p in
                    self._paginate("list_policies", "Policies", Filter="SERVICE_CONTROL_POLICY")}
        self.scp_ids = {}
        for name in sorted(names):
            body = self.load_scp(name)
            if name in existing:
                pid = existing[name]
                current = self.org.describe_policy(PolicyId=pid)["Policy"]["Content"]
                if json.loads(current) != json.loads(body):
                    self.log("update-scp", name)
                    if self.apply:
                        self.org.update_policy(PolicyId=pid, Content=body)
                self.scp_ids[name] = pid
            else:
                self.log("create-scp", name)
                self.scp_ids[name] = (self.org.create_policy(
                    Name=name, Type="SERVICE_CONTROL_POLICY", Content=body,
                    Description=f"managed by orgctl: {name}")["Policy"]["PolicySummary"]["Id"]
                    if self.apply else f"<new:{name}>")

    def ensure_attachments(self):
        for ou_name, cfg in self.m["ous"].items():
            want = list(cfg["scps"]) + (self.m["baseline_scps"] if cfg["baseline"] else [])
            target = self.ou_ids[ou_name]
            have = set()
            if not target.startswith("<"):
                have = {p["Name"] for p in self._paginate("list_policies_for_target", "Policies",
                                                          TargetId=target, Filter="SERVICE_CONTROL_POLICY")}
            for scp in want:
                if scp not in have:
                    self.log("attach", f"{scp} -> OU {ou_name}")
                    if self.apply:
                        self.org.attach_policy(PolicyId=self.scp_ids[scp], TargetId=target)

    # ---------- accounts ----------
    def existing_accounts(self):
        return {a["Name"]: a for a in self._paginate("list_accounts", "Accounts") if a["Status"] == "ACTIVE"}

    def parent_of(self, account_id):
        return self.org.list_parents(ChildId=account_id)["Parents"][0]["Id"]

    def create_account(self, acct):
        email = self.m["email_pattern"].format(name=acct["name"])
        self.log("create-acct", f"{acct['name']} <{email}> -> {acct['ou']}")
        if not self.apply:
            return None
        req = self.org.create_account(Email=email, AccountName=acct["name"], IamUserAccessToBilling="ALLOW",
                                      Tags=[{"Key": "managed-by", "Value": "orgctl"}])["CreateAccountStatus"]
        while req["State"] == "IN_PROGRESS":
            time.sleep(10)
            req = self.org.describe_create_account_status(CreateAccountRequestId=req["Id"])["CreateAccountStatus"]
        if req["State"] != "SUCCEEDED":
            sys.exit(f"create_account failed for {acct['name']}: {req.get('FailureReason')}")
        return req["AccountId"]

    def ensure_accounts(self):
        existing = self.existing_accounts()
        self.account_ids = {}
        for acct in self.m["accounts"]:
            if acct["status"] != "active":
                self.log("skip", f"{acct['name']} (planned - no account created)")
                continue
            aid = acct.get("account_id") or (existing.get(acct["name"]) or {}).get("Id")
            if not aid:
                aid = self.create_account(acct)
            self.account_ids[acct["name"]] = aid
            if aid and not self.ou_ids[acct["ou"]].startswith("<"):
                parent = self.parent_of(aid)
                if parent != self.ou_ids[acct["ou"]]:
                    self.log("move", f"{acct['name']} -> {acct['ou']}")
                    if self.apply:
                        self.org.move_account(AccountId=aid, SourceParentId=parent,
                                              DestinationParentId=self.ou_ids[acct["ou"]])

    # ---------- budgets ----------
    def ensure_budget_role(self):
        trust = (POLICY_DIR / "budgets-action-role-trust.json").read_text().replace("${MGMT_ACCOUNT_ID}", self.mgmt_id)
        perms = ((POLICY_DIR / "budgets-action-role-permissions.json").read_text()
                 .replace("${MGMT_ACCOUNT_ID}", self.mgmt_id)
                 .replace("${FREEZE_POLICY_ID}", self.scp_ids.get(FREEZE_SCP, "")))
        try:
            self.role_arn = self.iam.get_role(RoleName=BUDGET_ROLE)["Role"]["Arn"]
        except ClientError as e:
            if e.response["Error"]["Code"] != "NoSuchEntity":
                raise
            self.log("create-role", BUDGET_ROLE)
            self.role_arn = f"arn:aws:iam::{self.mgmt_id}:role/{BUDGET_ROLE}"
            if self.apply:
                self.iam.create_role(RoleName=BUDGET_ROLE, AssumeRolePolicyDocument=trust,
                                     Description="AWS Budgets: attach spend-freeze SCP")
        if self.apply:
            self.iam.put_role_policy(RoleName=BUDGET_ROLE, PolicyName="freeze-scp-only", PolicyDocument=perms)

    def ensure_budgets(self):
        existing = {b["BudgetName"] for page in self.budgets.get_paginator("describe_budgets").paginate(
            AccountId=self.mgmt_id) for b in page.get("Budgets", [])}
        sub = [{"SubscriptionType": "EMAIL", "Address": self.m["alert_email"]}]
        for acct in self.m["accounts"]:
            aid = self.account_ids.get(acct["name"])
            if not aid:
                continue
            name = f"orgctl-{acct['name']}"
            if name in existing:
                continue
            self.log("budget", f"{name} ${acct['budget_usd']}/mo")
            if not self.apply:
                continue
            self.budgets.create_budget(
                AccountId=self.mgmt_id,
                Budget={"BudgetName": name, "BudgetType": "COST", "TimeUnit": "MONTHLY",
                        "BudgetLimit": {"Amount": str(acct["budget_usd"]), "Unit": "USD"},
                        "CostFilters": {"LinkedAccount": [aid]}},
                NotificationsWithSubscribers=[
                    {"Notification": {"NotificationType": nt, "ComparisonOperator": "GREATER_THAN",
                                      "Threshold": th, "ThresholdType": "PERCENTAGE"}, "Subscribers": sub}
                    for nt, th in (("ACTUAL", 50), ("ACTUAL", 80), ("FORECASTED", 100))])
            if acct["ou"] == "Academic":
                self.log("freeze", f"{name}: auto-attach {FREEZE_SCP} at 100%")
                self.budgets.create_budget_action(
                    AccountId=self.mgmt_id, BudgetName=name, NotificationType="ACTUAL",
                    ActionType="APPLY_SCP_POLICY",
                    ActionThreshold={"ActionThresholdValue": 100.0, "ActionThresholdType": "PERCENTAGE"},
                    Definition={"ScpActionDefinition": {"PolicyId": self.scp_ids[FREEZE_SCP], "TargetIds": [aid]}},
                    ExecutionRoleArn=self.role_arn, ApprovalModel="AUTOMATIC", Subscribers=sub)

    # ---------- handover ----------
    def handover(self, name):
        acct = next((a for a in self.m["accounts"] if a["name"] == name), None)
        if not acct or acct["ou"] != "Production":
            sys.exit(f"{name}: only Production accounts can be handed over")
        self.ensure_ous()
        aid = acct.get("account_id") or (self.existing_accounts().get(name) or {}).get("Id")
        if not aid:
            sys.exit(f"{name}: account not found")
        self.log("move", f"{name} ({aid}) -> Transfer OU (baseline SCPs lifted, LeaveOrganization allowed)")
        if self.apply:
            self.org.move_account(AccountId=aid, SourceParentId=self.parent_of(aid),
                                  DestinationParentId=self.ou_ids["Transfer"])
        budget = f"orgctl-{name}"
        self.log("del-budget", budget)
        if self.apply:
            try:
                self.budgets.delete_budget(AccountId=self.mgmt_id, BudgetName=budget)
            except ClientError:
                pass
        print("\nClient checklist (in the member account, as root):")
        print(f"  1. Re-point root email alias for {name} to the client's address")
        print("  2. Root 'Forgot password' -> set password, enable MFA")
        print("  3. Add payment method + contact info, accept Customer Agreement")
        print("  4. Billing -> 'Leave organization'  (or: aws organizations leave-organization as root)")
        print("  5. Remove your SSO permission-set assignments for this account afterwards")

    def reconcile(self):
        self.ensure_scp_enabled()
        self.ensure_ous()
        self.ensure_scps()
        self.ensure_attachments()
        self.ensure_accounts()
        self.ensure_budget_role()
        self.ensure_budgets()
        if not self.apply:
            print("\nDry run only. Re-run with 'apply' to make changes.")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("command", choices=["plan", "apply", "handover"])
    ap.add_argument("account", nargs="?")
    ap.add_argument("--profile", default="mgmt-admin")
    ap.add_argument("--manifest", default=str(ROOT / "org-manifest.json"))
    ap.add_argument("--apply", action="store_true", help="required for handover to make changes")
    a = ap.parse_args()
    ctl = OrgCtl(a.profile, a.manifest, apply=(a.command == "apply" or a.apply))
    if a.command == "handover":
        if not a.account:
            ap.error("handover needs an account name")
        ctl.handover(a.account)
    else:
        ctl.reconcile()


if __name__ == "__main__":
    main()
