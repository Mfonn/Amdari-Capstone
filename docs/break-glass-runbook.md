# Break-glass runbook: emergency shell into a running container

**When to use it:** only when an app container must be inspected from the inside and logs and metrics are not enough, for example a live incident. Day to day, the shell is off.

**What makes it "break-glass":** the role is normally unused, only an approved person may use it, every use sends an alert, the session ends after one hour, and the steps below leave things exactly as they were.

**Names used below:**
- Role: `sentinelpay-dev-break-glass-ecs-exec`
- Cluster: `sentinelpay-dev-ecs-cluster`
- Services: `sentinelpay-dev-payments-service`, `sentinelpay-dev-kyc-service`
- Task roles: `sentinelpay-dev-payments-task-role`, `sentinelpay-dev-kyc-task-role`
- Shell permission policy: `sentinelpay-dev-ecs-exec-ssm-messages`

## 1. Get approval first

A named approver must agree before anything else happens. Record it in the evidence log:

| Field | Entry |
|---|---|
| Date and time | |
| Reason (one sentence) | |
| Service and container | |
| Requested by | |
| Approved by | |
| Planned end time (at most one hour later) | |

In the sandbox, one person holds every role, so the approval is a written record. In production, the approver is a second person, and the day-to-day roles would not be administrators.

## 2. Assume the role (about one minute)

In the Git Bash terminal, with your SSO sign-in active:

```bash
export AWS_PROFILE=SandboxAdmin-270840512584
ACCOUNT_ID=$(aws sts get-caller-identity --query Account --output text)
CREDS=$(aws sts assume-role --role-arn arn:aws:iam::$ACCOUNT_ID:role/sentinelpay-dev-break-glass-ecs-exec --role-session-name incident-001 --duration-seconds 3600 --query Credentials --output json)
export AWS_ACCESS_KEY_ID=$(echo "$CREDS" | python3 -c "import sys,json; print(json.load(sys.stdin)['AccessKeyId'])")
export AWS_SECRET_ACCESS_KEY=$(echo "$CREDS" | python3 -c "import sys,json; print(json.load(sys.stdin)['SecretAccessKey'])")
export AWS_SESSION_TOKEN=$(echo "$CREDS" | python3 -c "import sys,json; print(json.load(sys.stdin)['SessionToken'])")
unset CREDS AWS_PROFILE
```

An alert email goes out as soon as the role is assumed. That is expected. Change `incident-001` to a unique label for each use.

## 3. Switch the shell on for one service

```bash
aws ecs update-service --cluster sentinelpay-dev-ecs-cluster --service sentinelpay-dev-payments-service --enable-execute-command --force-new-deployment
aws iam attach-role-policy --role-name sentinelpay-dev-payments-task-role --policy-arn arn:aws:iam::$ACCOUNT_ID:policy/sentinelpay-dev-ecs-exec-ssm-messages
```

The first line allows shells on that service and restarts its tasks. The second gives the task the permission it needs to open a session. Wait until the new tasks are running.

## 4. Open the shell

```bash
aws ecs list-tasks --cluster sentinelpay-dev-ecs-cluster --service-name sentinelpay-dev-payments-service
aws ecs execute-command --cluster sentinelpay-dev-ecs-cluster --task TASK_ID --container payments-api --interactive --command "/bin/sh"
```

Replace `TASK_ID` with the ID from the first command. This needs the AWS Session Manager plugin installed on your computer. The container's filesystem is read-only, so inspect rather than change things.

## 5. Put everything back (do not skip)

```bash
aws iam detach-role-policy --role-name sentinelpay-dev-payments-task-role --policy-arn arn:aws:iam::$ACCOUNT_ID:policy/sentinelpay-dev-ecs-exec-ssm-messages
aws ecs update-service --cluster sentinelpay-dev-ecs-cluster --service sentinelpay-dev-payments-service --no-enable-execute-command --force-new-deployment
unset AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN
```

For the KYC service, repeat the same commands with the KYC service, task role and container names.

## 6. Review within 24 hours

- Confirm the alert email arrived and matches the approval record.
- In CloudTrail, find the AssumeRole event and the ExecuteCommand events, and attach them to the record.
- Confirm Terraform shows no differences (`terraform plan`). Because the shell setting is controlled by Terraform, any leftover change appears here and is reverted by the next apply.
- Write down what was found.

## Limits to state honestly

- In this sandbox the daily sign-in role (SandboxAdmin) is an administrator, so it could do all of this without the break-glass role. The role adds scoping, an approval record and an alert, but real separation needs day-to-day roles that are not administrators.
- The alert watches the region where the role is assumed (London).
- The first real test happens after the deployment.
