terraform {
  backend "s3" {
    bucket         = "sentinelpay-dev-tfstate-capstone123"
    key            = "dev/network/terraform.tfstate"
    region         = "eu-west-2"
    encrypt        = true
    kms_key_id     = "arn:aws:kms:eu-west-2:270840512584:key/211ed770-6787-45b7-8c5e-108c3a3e93f2"
    dynamodb_table = "sentinelpay-terraform-locks"
  }
}