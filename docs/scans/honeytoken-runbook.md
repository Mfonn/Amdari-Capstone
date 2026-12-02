# Honeytoken runbook (run after the environment is deployed)

**What it is:** a fake AWS access key, planted where an intruder would look (the app containers' environment). The key belongs to a user that can do nothing (a deny-all policy). Nobody legitimate ever uses it, so *any* use is an attack signal, and an alert fires.

**Why a person creates the key and not Terraform:** the pipeline is deliberately blocked from creating access keys, and a key created by Terraform would be written into the state file. Creating it by hand keeps both clean.

**Rules for the key:** never paste it into chat, a document, git or a screenshot. Screenshots of the alert are fine; screenshots showing the secret key are not.

User name: `sentinelpay-dev-honeytoken-user`
Bait secret name: `sentinelpay-dev/decoy/legacy-backup-credentials`

Use the Git Bash terminal, with your profile set (`export AWS_PROFILE=SandboxAdmin-270840512584`) and a fresh `aws sso login` if needed.

## Step 1: confirm the honeytoken user exists

```bash
aws iam get-user --user-name sentinelpay-dev-honeytoken-user
```

You should see the user with the path `/security/honeytokens/`. If it says "NoSuchEntity", the environment has not been deployed yet.

## Step 2: create the key and store it as the bait secret, without writing it to a file

```bash
KEY_JSON=$(aws iam create-access-key --user-name sentinelpay-dev-honeytoken-user --query AccessKey --output json)
SECRET_JSON=$(echo "$KEY_JSON" | python3 -c "import sys,json; k=json.load(sys.stdin); print(json.dumps({'access_key_id': k['AccessKeyId'], 'secret_access_key': k['SecretAccessKey']}))")
aws secretsmanager create-secret --region eu-west-2 --name sentinelpay-dev/decoy/legacy-backup-credentials --secret-string "$SECRET_JSON"
unset KEY_JSON SECRET_JSON
```

The last line clears the key from the terminal's memory. The secret's name is chosen to look like a forgotten backup credential.

## Step 3: plant the bait in the app containers

Add this line to `infra/dev/terraform.tfvars`:

```
enable_honeytoken_decoy = true
```

Then run `terraform plan` and `terraform apply` in `infra/dev`. The two app task definitions now include two extra environment values, `LEGACY_BACKUP_AWS_ACCESS_KEY_ID` and `LEGACY_BACKUP_AWS_SECRET_ACCESS_KEY`, which an intruder who reads the container's environment or memory would find.

## Step 4: test the alarm (pretend to be the thief)

```bash
CREDS=$(aws secretsmanager get-secret-value --region eu-west-2 --secret-id sentinelpay-dev/decoy/legacy-backup-credentials --query SecretString --output text)
export STOLEN_ID=$(echo "$CREDS" | python3 -c "import sys,json; print(json.load(sys.stdin)['access_key_id'])")
export STOLEN_SECRET=$(echo "$CREDS" | python3 -c "import sys,json; print(json.load(sys.stdin)['secret_access_key'])")
unset CREDS
env -u AWS_PROFILE AWS_ACCESS_KEY_ID="$STOLEN_ID" AWS_SECRET_ACCESS_KEY="$STOLEN_SECRET" aws sts get-caller-identity --region eu-west-2
unset STOLEN_ID STOLEN_SECRET
```

**Expected:** the command prints the honeytoken user's address (`...user/security/honeytokens/sentinelpay-dev-honeytoken-user`), because asking "who am I?" is always allowed. Within a few minutes, an email arrives from the security alerts topic. (You must have confirmed the subscription email first.)

## Evidence to keep for submission

- The IAM user page for the honeytoken user, showing its deny-all policy.
- The bait secret's page in Secrets Manager (name and creation date only, never the values).
- The task definition showing the two `LEGACY_BACKUP_...` entries under secrets (names only).
- The alert email, and the matching CloudTrail event (event name, user name, source IP).
- The EventBridge rule `sentinelpay-dev-honeytoken-used` and its SNS target.

## Known limit (note it in the findings)

The alert rule watches the region the key is used in (London). A thief who first calls a *global* service (for example IAM through its global address) would be logged in a different region and could be missed by this rule. A stronger design sends CloudTrail to CloudWatch Logs and alarms on a metric filter that matches the honeytoken user across all regions. That is a good Week 3 improvement.
