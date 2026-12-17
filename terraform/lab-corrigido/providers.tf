# Laboratório para o scanner: só roda "terraform plan", nunca apply.
# Credenciais falsas de propósito: o plano de recursos novos não chama a API.
terraform {
  required_version = ">= 1.6"
  required_providers {
    aws = { source = "hashicorp/aws", version = "~> 6.0" }
  }
}

provider "aws" {
  region                      = "us-east-1"
  access_key                  = "laboratorio"
  secret_key                  = "laboratorio"
  skip_credentials_validation = true
  skip_requesting_account_id  = true
  skip_metadata_api_check     = true
  skip_region_validation      = true
}
