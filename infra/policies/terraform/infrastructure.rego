package terraform.security

# Day 13: rules that block insecure Terraform BEFORE it is applied.
# They read the JSON version of a Terraform plan (terraform show -json).
# Each deny[...] rule stops the pipeline. Each warn[...] rule only reports.
# The older file in this folder (security.rego) holds the first set of rules.

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

# A resource that exists in the plan and is not being deleted
managed(rc) {
  rc.mode == "managed"
  not is_delete(rc)
}

# Access-log buckets that may use AWS-managed (SSE-S3) encryption because the
# AWS log-delivery services cannot write to a bucket locked with our own key.
# Each one has a written exception in the ADRs.
sse_s3_exceptions := {"kyc_logs", "alb_logs", "state_logs"}

sse_s3_allowed(rc) {
  name := sse_s3_exceptions[_]
  contains(rc.address, sprintf(".%s", [name]))
}

iam_policy_types := {"aws_iam_policy", "aws_iam_role_policy", "aws_iam_user_policy", "aws_iam_group_policy"}

statements(doc) = s {
  is_array(doc.Statement)
  s := doc.Statement
}

statements(doc) = s {
  is_object(doc.Statement)
  s := [doc.Statement]
}

action_is_wildcard(stmt) {
  stmt.Action == "*"
}

action_is_wildcard(stmt) {
  stmt.Action[_] == "*"
}

resource_is_wildcard(stmt) {
  stmt.Resource == "*"
}

resource_is_wildcard(stmt) {
  stmt.Resource[_] == "*"
}

# Some provider settings appear in plan JSON as the text "true" instead of the
# real value true. Treat both as "on".
is_on(value) {
  value == true
}

is_on(value) {
  value == "true"
}

trail_has_key(rc) {
  rc.change.after.kms_key_id != null
  rc.change.after.kms_key_id != ""
}

access_logs_on(rc) {
  rc.change.after.access_logs[_].enabled == true
}

# ---------------------------------------------------------------------------
# Identity: no policy may allow every action on every resource
# ---------------------------------------------------------------------------

deny[msg] {
  rc := input.resource_changes[_]
  managed(rc)
  iam_policy_types[rc.type]
  doc := json.unmarshal(rc.change.after.policy)
  stmt := statements(doc)[_]
  stmt.Effect == "Allow"
  action_is_wildcard(stmt)
  resource_is_wildcard(stmt)

  msg := sprintf("IAM policy allows every action on every resource (Action * on Resource *): %s", [rc.address])
}

# ---------------------------------------------------------------------------
# Encryption and keys
# ---------------------------------------------------------------------------

deny[msg] {
  rc := input.resource_changes[_]
  managed(rc)
  rc.type == "aws_kms_key"
  rc.change.after.enable_key_rotation != true

  msg := sprintf("KMS keys must have automatic rotation turned on: %s", [rc.address])
}

deny[msg] {
  rc := input.resource_changes[_]
  managed(rc)
  rc.type == "aws_s3_bucket_server_side_encryption_configuration"
  not sse_s3_allowed(rc)
  rule := rc.change.after.rule[_]
  rule.apply_server_side_encryption_by_default[_].sse_algorithm != "aws:kms"

  msg := sprintf("S3 buckets must be encrypted with our own KMS key (aws:kms), not AWS-managed keys: %s", [rc.address])
}

deny[msg] {
  rc := input.resource_changes[_]
  managed(rc)
  rc.type == "aws_elasticache_replication_group"
  not is_on(rc.change.after.at_rest_encryption_enabled)

  msg := sprintf("ElastiCache must be encrypted at rest: %s", [rc.address])
}

deny[msg] {
  rc := input.resource_changes[_]
  managed(rc)
  rc.type == "aws_elasticache_replication_group"
  not is_on(rc.change.after.transit_encryption_enabled)

  msg := sprintf("ElastiCache must be encrypted in transit: %s", [rc.address])
}

# The KYC documents bucket must be write-protected with Object Lock
deny[msg] {
  rc := input.resource_changes[_]
  managed(rc)
  rc.type == "aws_s3_bucket"
  contains(rc.change.after.bucket, "kyc-documents")
  rc.change.after.object_lock_enabled != true

  msg := sprintf("The KYC documents bucket must have Object Lock enabled: %s", [rc.address])
}

# ---------------------------------------------------------------------------
# Detection: the audit trail must be encrypted with our own key
# (skipped when the key is only known after apply)
# ---------------------------------------------------------------------------

deny[msg] {
  rc := input.resource_changes[_]
  managed(rc)
  rc.type == "aws_cloudtrail"
  not trail_has_key(rc)
  not rc.change.after_unknown.kms_key_id

  msg := sprintf("CloudTrail must be encrypted with a KMS key: %s", [rc.address])
}

# ---------------------------------------------------------------------------
# Supply chain, compute and edge
# ---------------------------------------------------------------------------

deny[msg] {
  rc := input.resource_changes[_]
  managed(rc)
  rc.type == "aws_ecr_repository"
  rc.change.after.image_tag_mutability != "IMMUTABLE"

  msg := sprintf("Container image tags must be immutable: %s", [rc.address])
}

deny[msg] {
  rc := input.resource_changes[_]
  managed(rc)
  rc.type == "aws_ecs_service"
  rc.change.after.enable_execute_command == true

  msg := sprintf("Interactive shell access (ECS Exec) must stay off except through the break-glass role: %s", [rc.address])
}

deny[msg] {
  rc := input.resource_changes[_]
  managed(rc)
  rc.type == "aws_lb"
  rc.change.after.drop_invalid_header_fields != true

  msg := sprintf("Load balancer must drop invalid HTTP header fields: %s", [rc.address])
}

deny[msg] {
  rc := input.resource_changes[_]
  managed(rc)
  rc.type == "aws_lb"
  not access_logs_on(rc)

  msg := sprintf("Load balancer access logs must be turned on: %s", [rc.address])
}

# Documented exception: the sandbox serves plain HTTP (see the ADR).
# Reported as a warning so it stays visible but does not stop the pipeline.
warn[msg] {
  rc := input.resource_changes[_]
  managed(rc)
  rc.type == "aws_lb_listener"
  rc.change.after.protocol == "HTTP"
  rc.change.after.default_action[_].type != "redirect"

  msg := sprintf("Plain HTTP listener (documented exception, ADR-http-only-sandbox-load-balancer): %s", [rc.address])
}
