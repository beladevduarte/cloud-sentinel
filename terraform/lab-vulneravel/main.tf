# Cada recurso aqui tem um erro comum de configuração. Não aplique.

# --- Armazenamento -------------------------------------------------------------------------

resource "aws_s3_bucket" "relatorios" {
  bucket = "cs-lab-relatorios-financeiros"
}

resource "aws_s3_bucket_public_access_block" "relatorios" {
  bucket                  = aws_s3_bucket.relatorios.id
  block_public_acls       = false
  block_public_policy     = false
  ignore_public_acls      = false
  restrict_public_buckets = false
}

resource "aws_s3_bucket_policy" "relatorios" {
  bucket = aws_s3_bucket.relatorios.id
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{
      Sid       = "LeituraPublica"
      Effect    = "Allow"
      Principal = "*"
      Action    = ["s3:GetObject", "s3:ListBucket"]
      Resource  = ["arn:aws:s3:::cs-lab-relatorios-financeiros", "arn:aws:s3:::cs-lab-relatorios-financeiros/*"]
    }]
  })
}

resource "aws_s3_bucket_ownership_controls" "relatorios" {
  bucket = aws_s3_bucket.relatorios.id
  rule {
    object_ownership = "BucketOwnerPreferred"
  }
}

resource "aws_s3_bucket_acl" "relatorios" {
  bucket     = aws_s3_bucket.relatorios.id
  acl        = "public-read"
  depends_on = [aws_s3_bucket_ownership_controls.relatorios]
}

# --- Rede ----------------------------------------------------------------------------------

resource "aws_vpc" "lab" {
  cidr_block = "10.40.0.0/16"
}

resource "aws_default_security_group" "padrao" {
  vpc_id = aws_vpc.lab.id
  ingress {
    protocol  = "-1"
    self      = true
    from_port = 0
    to_port   = 0
  }
}

resource "aws_security_group" "app" {
  name   = "app"
  vpc_id = aws_vpc.lab.id

  ingress {
    description = "SSH de qualquer lugar"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  ingress {
    description      = "RDP pelo IPv6"
    from_port        = 3389
    to_port          = 3389
    protocol         = "tcp"
    ipv6_cidr_blocks = ["::/0"]
  }

  ingress {
    description = "PostgreSQL aberto"
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_security_group" "legado" {
  name   = "legado"
  vpc_id = aws_vpc.lab.id
}

resource "aws_vpc_security_group_ingress_rule" "legado_tudo" {
  security_group_id = aws_security_group.legado.id
  ip_protocol       = "-1"
  cidr_ipv4         = "0.0.0.0/0"
}

# --- Computação e dados --------------------------------------------------------------------

resource "aws_instance" "app" {
  ami                    = "ami-0123456789abcdef0"
  instance_type          = "t3.micro"
  vpc_security_group_ids = [aws_security_group.app.id]

  metadata_options {
    http_tokens = "optional"
  }
}

resource "aws_db_instance" "clientes" {
  identifier                  = "clientes"
  engine                      = "postgres"
  instance_class              = "db.t4g.micro"
  allocated_storage           = 20
  username                    = "app"
  manage_master_user_password = true
  publicly_accessible         = true
  storage_encrypted           = false
  skip_final_snapshot         = true
}

resource "aws_kms_key" "dados" {
  description = "chave dos dados da aplicação"
}

# --- Registro ------------------------------------------------------------------------------

resource "aws_cloudtrail" "conta" {
  name           = "conta"
  s3_bucket_name = "cs-lab-trilha"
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
      Condition = { StringEquals = { "token.actions.githubusercontent.com:aud" = "sts.amazonaws.com" } }
    }]
  })
}

resource "aws_iam_policy" "deploy" {
  name   = "deploy"
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["iam:PassRole", "ec2:RunInstances", "ec2:Describe*"]
      Resource = "*"
    }]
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
    }]
  })
}

resource "aws_iam_user" "relatorios" {
  name = "relatorios"
}

resource "aws_iam_user_policy_attachment" "relatorios_admin" {
  user       = aws_iam_user.relatorios.name
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}

resource "aws_iam_policy" "emergencia" {
  name   = "acesso-emergencia"
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }]
  })
}
