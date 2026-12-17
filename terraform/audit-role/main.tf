# Papel somente leitura para o GitHub Actions auditar a conta sem chave de acesso guardada.
# O token OIDC do GitHub só é aceito para o branch main deste repositório.

terraform {
  required_version = ">= 1.6"
  required_providers {
    aws = { source = "hashicorp/aws", version = "~> 6.0" }
  }
}

variable "github_repo" {
  description = "Repositório autorizado, no formato dono/nome"
  type        = string
  default     = "beladevduarte/cloud-sentinel"
}

variable "create_oidc_provider" {
  description = "false se a conta já tem o provedor OIDC do GitHub"
  type        = bool
  default     = true
}

data "aws_caller_identity" "atual" {}

resource "aws_iam_openid_connect_provider" "github" {
  count          = var.create_oidc_provider ? 1 : 0
  url            = "https://token.actions.githubusercontent.com"
  client_id_list = ["sts.amazonaws.com"]
}

locals {
  provider_arn = "arn:aws:iam::${data.aws_caller_identity.atual.account_id}:oidc-provider/token.actions.githubusercontent.com"
}

resource "aws_iam_role" "auditoria" {
  name                 = "cloud-sentinel-auditoria"
  max_session_duration = 3600
  assume_role_policy   = jsonencode({
    Version   = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Federated = local.provider_arn }
      Action    = "sts:AssumeRoleWithWebIdentity"
      Condition = {
        StringEquals = {
          "token.actions.githubusercontent.com:aud" = "sts.amazonaws.com"
          "token.actions.githubusercontent.com:sub" = "repo:${var.github_repo}:ref:refs/heads/main"
        }
      }
    }]
  })
  depends_on = [aws_iam_openid_connect_provider.github]
}

# SecurityAudit lê configuração de segurança; ViewOnlyAccess cobre listagens que ela não inclui.
resource "aws_iam_role_policy_attachment" "security_audit" {
  role       = aws_iam_role.auditoria.name
  policy_arn = "arn:aws:iam::aws:policy/SecurityAudit"
}

resource "aws_iam_role_policy_attachment" "view_only" {
  role       = aws_iam_role.auditoria.name
  policy_arn = "arn:aws:iam::aws:policy/job-function/ViewOnlyAccess"
}

output "role_arn" {
  description = "Coloque em Settings > Variables do repositório como AWS_AUDIT_ROLE_ARN"
  value       = aws_iam_role.auditoria.arn
}
