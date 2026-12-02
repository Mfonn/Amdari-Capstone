# The three pipeline roles. After the first apply, copy these values into the
# GitHub repository variables (see docs/github-pipeline-setup.md).

output "github_actions_plan_role_arn" {
  description = "Read-only role for pull requests and the plan job. Repository variable: AWS_PLAN_ROLE_ARN."
  value       = module.identity.github_actions_plan_role_arn
}

output "github_actions_publish_role_arn" {
  description = "Image-push-only role for the main branch. Repository variable: AWS_PUBLISH_ROLE_ARN."
  value       = module.identity.github_actions_publish_role_arn
}
