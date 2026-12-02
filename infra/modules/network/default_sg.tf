# Day 9: empty the VPC's default security group so nothing can use it by accident.
# Resources must use explicit, purpose-built security groups instead.

resource "aws_default_security_group" "default" {
  vpc_id = aws_vpc.main.id

  # No ingress or egress blocks = all rules removed

  tags = merge(local.common_tags, {
    Name = "${local.name_prefix}-default-sg-locked"
  })
}
