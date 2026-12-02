package terraform.security

# Tests for the Day 13 rules. Run them with:  conftest verify --policy <this folder>

wildcard_policy := json.marshal({
  "Version": "2012-10-17",
  "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}],
})

scoped_policy := json.marshal({
  "Version": "2012-10-17",
  "Statement": [{"Effect": "Allow", "Action": ["s3:GetObject"], "Resource": "arn:aws:s3:::bucket/*"}],
})

deny_all_policy := json.marshal({
  "Version": "2012-10-17",
  "Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*"}],
})

change(address, type, after) = {
  "address": address,
  "mode": "managed",
  "type": type,
  "change": {"actions": ["create"], "after": after},
}

test_wildcard_policy_is_denied {
  plan := {"resource_changes": [change("aws_iam_policy.bad", "aws_iam_policy", {"policy": wildcard_policy})]}
  count(deny) == 1 with input as plan
}

test_scoped_policy_is_allowed {
  plan := {"resource_changes": [change("aws_iam_policy.ok", "aws_iam_policy", {"policy": scoped_policy})]}
  count(deny) == 0 with input as plan
}

test_deny_all_policy_is_allowed {
  plan := {"resource_changes": [change("aws_iam_role_policy.contain", "aws_iam_role_policy", {"policy": deny_all_policy})]}
  count(deny) == 0 with input as plan
}

test_kms_key_without_rotation_is_denied {
  plan := {"resource_changes": [change("aws_kms_key.bad", "aws_kms_key", {"enable_key_rotation": false})]}
  count(deny) == 1 with input as plan
}

test_kms_key_with_rotation_is_allowed {
  plan := {"resource_changes": [change("aws_kms_key.ok", "aws_kms_key", {"enable_key_rotation": true})]}
  count(deny) == 0 with input as plan
}

test_s3_with_aws_managed_key_is_denied {
  after := {"rule": [{"apply_server_side_encryption_by_default": [{"sse_algorithm": "AES256"}]}]}
  plan := {"resource_changes": [change("aws_s3_bucket_server_side_encryption_configuration.kyc_documents", "aws_s3_bucket_server_side_encryption_configuration", after)]}
  count(deny) == 1 with input as plan
}

test_s3_with_own_key_is_allowed {
  after := {"rule": [{"apply_server_side_encryption_by_default": [{"sse_algorithm": "aws:kms"}]}]}
  plan := {"resource_changes": [change("aws_s3_bucket_server_side_encryption_configuration.kyc_documents", "aws_s3_bucket_server_side_encryption_configuration", after)]}
  count(deny) == 0 with input as plan
}

test_access_log_bucket_exception_is_allowed {
  after := {"rule": [{"apply_server_side_encryption_by_default": [{"sse_algorithm": "AES256"}]}]}
  plan := {"resource_changes": [change("module.compute_edge.aws_s3_bucket_server_side_encryption_configuration.alb_logs", "aws_s3_bucket_server_side_encryption_configuration", after)]}
  count(deny) == 0 with input as plan
}

test_cloudtrail_bucket_cannot_use_exception {
  after := {"rule": [{"apply_server_side_encryption_by_default": [{"sse_algorithm": "AES256"}]}]}
  plan := {"resource_changes": [change("module.detection_policy.aws_s3_bucket_server_side_encryption_configuration.cloudtrail_logs[0]", "aws_s3_bucket_server_side_encryption_configuration", after)]}
  count(deny) == 1 with input as plan
}

test_redis_without_transit_encryption_is_denied {
  plan := {"resource_changes": [change("aws_elasticache_replication_group.redis[0]", "aws_elasticache_replication_group", {"at_rest_encryption_enabled": true, "transit_encryption_enabled": false})]}
  count(deny) == 1 with input as plan
}

test_kyc_bucket_without_object_lock_is_denied {
  plan := {"resource_changes": [change("aws_s3_bucket.kyc_documents", "aws_s3_bucket", {"bucket": "sentinelpay-dev-kyc-documents-123", "object_lock_enabled": false})]}
  count(deny) == 1 with input as plan
}

test_kyc_bucket_with_object_lock_is_allowed {
  plan := {"resource_changes": [change("aws_s3_bucket.kyc_documents", "aws_s3_bucket", {"bucket": "sentinelpay-dev-kyc-documents-123", "object_lock_enabled": true})]}
  count(deny) == 0 with input as plan
}

test_cloudtrail_without_key_is_denied {
  plan := {"resource_changes": [{
    "address": "aws_cloudtrail.main", "mode": "managed", "type": "aws_cloudtrail",
    "change": {"actions": ["create"], "after": {"kms_key_id": null}, "after_unknown": {}},
  }]}
  count(deny) == 1 with input as plan
}

test_cloudtrail_with_key_known_after_apply_is_allowed {
  plan := {"resource_changes": [{
    "address": "aws_cloudtrail.main", "mode": "managed", "type": "aws_cloudtrail",
    "change": {"actions": ["create"], "after": {}, "after_unknown": {"kms_key_id": true}},
  }]}
  count(deny) == 0 with input as plan
}

test_mutable_image_tags_are_denied {
  plan := {"resource_changes": [change("aws_ecr_repository.payments", "aws_ecr_repository", {"image_tag_mutability": "MUTABLE"})]}
  count(deny) == 1 with input as plan
}

test_immutable_image_tags_are_allowed {
  plan := {"resource_changes": [change("aws_ecr_repository.payments", "aws_ecr_repository", {"image_tag_mutability": "IMMUTABLE"})]}
  count(deny) == 0 with input as plan
}

test_ecs_exec_is_denied {
  plan := {"resource_changes": [change("aws_ecs_service.payments", "aws_ecs_service", {"enable_execute_command": true})]}
  count(deny) == 1 with input as plan
}

test_load_balancer_without_logs_is_denied {
  plan := {"resource_changes": [change("aws_lb.app", "aws_lb", {"drop_invalid_header_fields": true, "access_logs": []})]}
  count(deny) == 1 with input as plan
}

test_load_balancer_with_logs_is_allowed {
  plan := {"resource_changes": [change("aws_lb.app", "aws_lb", {"drop_invalid_header_fields": true, "access_logs": [{"enabled": true}]})]}
  count(deny) == 0 with input as plan
}

test_http_listener_is_only_a_warning {
  plan := {"resource_changes": [change("aws_lb_listener.http", "aws_lb_listener", {"protocol": "HTTP", "default_action": [{"type": "fixed-response"}]})]}
  count(warn) == 1 with input as plan
  count(deny) == 0 with input as plan
}

test_resources_being_deleted_are_ignored {
  plan := {"resource_changes": [{
    "address": "aws_kms_key.old", "mode": "managed", "type": "aws_kms_key",
    "change": {"actions": ["delete"], "after": null},
  }]}
  count(deny) == 0 with input as plan
}

test_redis_settings_given_as_text_are_accepted {
  plan := {"resource_changes": [change("aws_elasticache_replication_group.redis[0]", "aws_elasticache_replication_group", {"at_rest_encryption_enabled": "true", "transit_encryption_enabled": true})]}
  count(deny) == 0 with input as plan
}

test_redis_without_at_rest_encryption_is_denied {
  plan := {"resource_changes": [change("aws_elasticache_replication_group.redis[0]", "aws_elasticache_replication_group", {"at_rest_encryption_enabled": "false", "transit_encryption_enabled": true})]}
  count(deny) == 1 with input as plan
}
