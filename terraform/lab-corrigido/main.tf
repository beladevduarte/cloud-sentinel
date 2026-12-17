# Os mesmos recursos do lab-vulneravel, corrigidos. O scanner deve sair limpo.

# --- Armazenamento -------------------------------------------------------------------------

resource "aws_s3_bucket" "relatorios" {
  bucket = "cs-lab-relatorios-financeiros"
}

resource "aws_s3_bucket_public_access_block" "relatorios" {
  bucket                  = aws_s3_bucket.relatorios.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_ownership_controls" "relatorios" {
  bucket = aws_s3_bucket.relatorios.id
  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_policy" "relatorios" {
  bucket = aws_s3_bucket.relatorios.id
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{
      Sid       = "SomenteTLS"
      Effect    = "Deny"
      Principal = "*"
      Action    = "s3:*"
      Resource  = ["arn:aws:s3:::cs-lab-relatorios-financeiros", "arn:aws:s3:::cs-lab-relatorios-financeiros/*"]
      Condition = { Bool = { "aws:SecureTransport" = "false" } }
    }]
  })
}

# --- Rede ----------------------------------------------------------------------------------

resource "aws_vpc" "lab" {
  cidr_block = "10.40.0.0/16"
}

resource "aws_s3_bucket" "logs" {
  bucket = "cs-lab-logs-de-rede"
}

resource "aws_s3_bucket_public_access_block" "logs" {
  bucket                  = aws_s3_bucket.logs.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_policy" "logs" {
  bucket = aws_s3_bucket.logs.id
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{
      Sid       = "SomenteTLS"
      Effect    = "Deny"
      Principal = "*"
      Action    = "s3:*"
      Resource  = ["arn:aws:s3:::cs-lab-logs-de-rede", "arn:aws:s3:::cs-lab-logs-de-rede/*"]
      Condition = { Bool = { "aws:SecureTransport" = "false" } }
    }]
  })
}

resource "aws_flow_log" "lab" {
  vpc_id               = aws_vpc.lab.id
  traffic_type         = "REJECT"
  log_destination_type = "s3"
  log_destination      = aws_s3_bucket.logs.arn
}

# Sem blocos ingress/egress: o SG padrão fica sem nenhuma regra.
resource "aws_default_security_group" "padrao" {
  vpc_id = aws_vpc.lab.id
}

resource "aws_security_group" "app" {
  name   = "app"
  vpc_id = aws_vpc.lab.id

  ingress {
    description = "HTTPS público"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_security_group" "banco" {
  name   = "banco"
  vpc_id = aws_vpc.lab.id
}

resource "aws_vpc_security_group_ingress_rule" "banco_da_app" {
  security_group_id            = aws_security_group.banco.id
  referenced_security_group_id = aws_security_group.app.id
  ip_protocol                  = "tcp"
  from_port                    = 5432
  to_port                      = 5432
}

# --- Computação e dados --------------------------------------------------------------------

resource "aws_instance" "app" {
  ami                    = "ami-0123456789abcdef0"
  instance_type          = "t3.micro"
  vpc_security_group_ids = [aws_security_group.app.id]

  metadata_options {
    http_tokens = "required"
  }
}

resource "aws_kms_key" "dados" {
  description         = "chave dos dados da aplicação"
  enable_key_rotation = true
}

resource "aws_db_instance" "clientes" {
  identifier                  = "clientes"
  engine                      = "postgres"
  instance_class              = "db.t4g.micro"
  allocated_storage           = 20
  username                    = "app"
  manage_master_user_password = true
  publicly_accessible         = false
  storage_encrypted           = true
  kms_key_id                  = aws_kms_key.dados.arn
  vpc_security_group_ids      = [aws_security_group.banco.id]
  skip_final_snapshot         = true
}

# --- Registro ------------------------------------------------------------------------------

resource "aws_cloudtrail" "conta" {
  name                          = "conta"
  s3_bucket_name                = "cs-lab-trilha"
  is_multi_region_trail         = true
  include_global_service_events = true
  enable_log_file_validation    = true
  kms_key_id                    = aws_kms_key.dados.arn
}

# --- Identidade ----------------------------------------------------------------------------

resource "aws_iam_role" "ci" {
  name               = "ci-deploy"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Federated = "arn:aws:iam::111111111111:oidc-provider/token.actions.githubusercontent.com" }
      Action    = "sts:AssumeRoleWithWebIdentity"
      Condition = {
        StringEquals = { "token.actions.githubusercontent.com:aud" = "sts.amazonaws.com" }
        StringLike   = { "token.actions.githubusercontent.com:sub" = "repo:beladevduarte/cloud-sentinel:ref:refs/heads/main" }
      }
    }]
  })
}

resource "aws_iam_policy" "deploy" {
  name   = "deploy"
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["ec2:RunInstances", "ec2:Describe*"]
        Resource = "*"
      },
      {
        Sid      = "SoOPapelDaAplicacao"
        Effect   = "Allow"
        Action   = "iam:PassRole"
        Resource = "arn:aws:iam::111111111111:role/app-instancia"
      }
    ]
  })
}

resource "aws_iam_role_policy_attachment" "ci_deploy" {
  role       = aws_iam_role.ci.name
  policy_arn = aws_iam_policy.deploy.arn
}

resource "aws_iam_role" "fornecedor" {
  name               = "fornecedor-monitoramento"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { AWS = "arn:aws:iam::222222222222:root" }
      Action    = "sts:AssumeRole"
      Condition = { StringEquals = { "sts:ExternalId" = "cs-lab-7f3a91" } }
    }]
  })
}

resource "aws_iam_group" "relatorios" {
  name = "relatorios"
}

resource "aws_iam_group_policy_attachment" "relatorios" {
  group      = aws_iam_group.relatorios.name
  policy_arn = "arn:aws:iam::aws:policy/ReadOnlyAccess"
}

resource "aws_iam_user" "relatorios" {
  name = "relatorios"
}

resource "aws_iam_user_group_membership" "relatorios" {
  user   = aws_iam_user.relatorios.name
  groups = [aws_iam_group.relatorios.name]
}
