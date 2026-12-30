"""Catálogo de verificações e modelo de achado.

Cada verificação traz a referência no CIS AWS Foundations Benchmark, nas versões
5.0.0 e 3.0.0, e o ID do controle equivalente no AWS Security Hub, quando existe, além da correção
em AWS CLI e em Terraform. Assim o relatório serve para quem audita e para quem
vai corrigir.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import IntEnum


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @property
    def label(self) -> str:
        return self.name.lower()

    @classmethod
    def parse(cls, text: str) -> Severity:
        return cls[text.strip().upper()]


# A v5.0.0 retirou, incluiu e reagrupou recomendações, e os números mudaram. O que não
# está aqui manteve o mesmo número. Fonte: tabela "Mapping of controls to CIS requirements
# in each version" do guia do AWS Security Hub. A 1.16 não é coberta pelo Security Hub e
# segue a numeração do próprio benchmark.
CIS_V3_TO_V5 = {
    "1.4": "1.3", "1.5": "1.4", "1.8": "1.7", "1.9": "1.8", "1.10": "1.9", "1.12": "1.11",
    "1.14": "1.13", "1.15": "1.14", "1.16": "1.15", "1.20": "1.19",
    "2.2.1": "5.1.1", "2.3.1": "2.2.1", "2.3.3": "2.2.3",
    "5.2": "5.3", "5.3": "5.4", "5.4": "5.5", "5.6": "5.7",
}


@dataclass(frozen=True)
class Check:
    id: str
    title: str
    severity: Severity
    area: str
    why: str
    fix: str
    cis: str = ""
    securityhub: str = ""
    cli: str = ""
    terraform: str = ""

    @property
    def cis_v5(self) -> str:
        return ", ".join(CIS_V3_TO_V5.get(n, n) for n in self.cis.split(", ")) if self.cis else ""

    @property
    def cis_label(self) -> str:
        """Os dois números, porque muita auditoria ainda é feita pela v3."""
        return f"CIS v5 {self.cis_v5} · v3 {self.cis}" if self.cis else ""


C = Check
CATALOG: dict[str, Check] = {c.id: c for c in [
    # IAM
    C("IAM-ROOT-KEYS", "Usuário root com chave de acesso", Severity.CRITICAL, "iam",
      "Chave do root não pode ser limitada por política nenhuma; vazou, a conta inteira é do atacante.",
      "Apague a chave do root e use usuários ou papéis com permissão mínima.", "1.4", "IAM.4",
      "Console > Credenciais de segurança do root > Chaves de acesso > Excluir (não há API para isso)."),
    C("IAM-ROOT-MFA", "Usuário root sem MFA", Severity.CRITICAL, "iam",
      "Sem MFA, a senha do root é a única barreira para o controle total da conta.",
      "Ative MFA no root, de preferência chave física (FIDO2).", "1.5", "IAM.9",
      "Console > Credenciais de segurança do root > Atribuir dispositivo MFA."),
    C("IAM-PASSWORD-POLICY", "Política de senha fraca ou ausente", Severity.MEDIUM, "iam",
      "Senha curta ou reaproveitada cai em ataque de dicionário e credential stuffing.",
      "Exija no mínimo 14 caracteres e impeça a reutilização das últimas 24 senhas.", "1.8, 1.9", "IAM.15, IAM.16",
      "aws iam update-account-password-policy --minimum-password-length 14 --password-reuse-prevention 24",
      'resource "aws_iam_account_password_policy" "this" {\n  minimum_password_length   = 14\n  password_reuse_prevention = 24\n}'),
    C("IAM-USER-MFA", "Usuário com acesso ao console sem MFA", Severity.HIGH, "iam",
      "Senha vazada em phishing vira acesso direto ao console.",
      "Exija MFA de todo usuário com senha de console, ou migre para IAM Identity Center.", "1.10", "IAM.5",
      "aws iam create-virtual-mfa-device ... && aws iam enable-mfa-device --user-name USUARIO ..."),
    C("IAM-STALE-CREDENTIALS", "Credencial sem uso há mais de 45 dias", Severity.MEDIUM, "iam",
      "Credencial esquecida é porta aberta que ninguém está olhando.",
      "Desative senhas e chaves sem uso há 45 dias ou mais.", "1.12", "IAM.22",
      "aws iam update-access-key --user-name USUARIO --access-key-id CHAVE --status Inactive"),
    C("IAM-KEY-ROTATION", "Chave de acesso com mais de 90 dias", Severity.MEDIUM, "iam",
      "Quanto mais velha a chave, maior a chance de ela estar em um laptop antigo, log ou repositório.",
      "Gire a chave ou, melhor, troque por papel com credencial temporária (OIDC, SSO).", "1.14", "IAM.3",
      "aws iam create-access-key --user-name USUARIO && aws iam delete-access-key --user-name USUARIO --access-key-id ANTIGA"),
    C("IAM-DIRECT-POLICY", "Usuário com política anexada direto", Severity.LOW, "iam",
      "Permissão espalhada por usuário é difícil de revisar e de revogar.",
      "Dê permissão por grupo ou papel, nunca direto no usuário.", "1.15", "IAM.2",
      "aws iam detach-user-policy --user-name USUARIO --policy-arn ARN && aws iam add-user-to-group ..."),
    C("IAM-ADMIN-POLICY", "Política com acesso administrativo total (*:*)", Severity.HIGH, "iam",
      "Action * em Resource * anula o princípio do menor privilégio.",
      "Troque por permissões das ações e recursos que o trabalho realmente usa (o IAM Access Analyzer gera a política a partir do CloudTrail).",
      "1.16", "IAM.1",
      terraform='# Gere uma política mínima a partir do uso real:\n# aws accessanalyzer start-policy-generation ...'),
    C("IAM-PRIVESC", "Permissões que permitem escalar privilégio", Severity.HIGH, "iam",
      "Algumas combinações deixam a identidade se dar permissão de administrador sem que nenhuma política diga 'admin'.",
      "Remova a ação indicada ou restrinja o Resource e use permissions boundary.", "", "",
      terraform='resource "aws_iam_role" "x" {\n  permissions_boundary = aws_iam_policy.boundary.arn\n}'),
    C("IAM-TRUST-PUBLIC", "Papel que qualquer conta da AWS pode assumir", Severity.CRITICAL, "iam",
      "Principal \"*\" sem condição na política de confiança deixa qualquer pessoa com conta AWS assumir o papel.",
      "Restrinja o Principal à conta ou serviço esperado e, para OIDC, fixe o sub do repositório.", "", "",
      terraform='condition {\n  test     = "StringLike"\n  variable = "token.actions.githubusercontent.com:sub"\n  values   = ["repo:ORG/REPO:ref:refs/heads/main"]\n}'),
    C("IAM-TRUST-OIDC-UNSCOPED", "Papel OIDC sem restrição de repositório", Severity.CRITICAL, "iam",
      "Confiança no provedor do GitHub sem condição no sub deixa qualquer repositório do GitHub assumir o papel.",
      "Adicione condição em token.actions.githubusercontent.com:sub com o repositório e o branch.", "", "",
      terraform='condition {\n  test     = "StringLike"\n  variable = "token.actions.githubusercontent.com:sub"\n  values   = ["repo:ORG/REPO:ref:refs/heads/main"]\n}'),
    C("IAM-TRUST-NO-EXTERNALID", "Papel para outra conta sem ExternalId", Severity.MEDIUM, "iam",
      "Sem ExternalId, um fornecedor pode ser enganado a usar o papel em nome de outro cliente (confused deputy).",
      "Exija sts:ExternalId na política de confiança.", "", "",
      terraform='condition {\n  test     = "StringEquals"\n  variable = "sts:ExternalId"\n  values   = [var.external_id]\n}'),
    C("IAM-ACCESS-ANALYZER", "IAM Access Analyzer desligado", Severity.LOW, "iam",
      "É ele que avisa quando um bucket, papel ou chave KMS fica acessível de fora da conta.",
      "Crie um analisador de acesso externo em cada região usada.", "1.20", "IAM.28",
      "aws accessanalyzer create-analyzer --analyzer-name conta --type ACCOUNT",
      'resource "aws_accessanalyzer_analyzer" "this" {\n  analyzer_name = "conta"\n}'),
    # S3
    C("S3-PUBLIC-ACCESS-BLOCK", "Bloqueio de acesso público do S3 incompleto", Severity.HIGH, "storage",
      "É a trava que impede que uma política ou ACL mal escrita exponha dados.",
      "Ative as quatro opções do Block Public Access na conta e no bucket.", "2.1.4", "S3.1, S3.8",
      "aws s3api put-public-access-block --bucket BUCKET --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true",
      'resource "aws_s3_bucket_public_access_block" "this" {\n  bucket                  = aws_s3_bucket.this.id\n  block_public_acls       = true\n  block_public_policy     = true\n  ignore_public_acls      = true\n  restrict_public_buckets = true\n}'),
    C("S3-PUBLIC-POLICY", "Bucket com política que libera acesso público", Severity.CRITICAL, "storage",
      "Principal \"*\" sem condição deixa qualquer pessoa na internet ler ou gravar no bucket.",
      "Remova o Principal \"*\" ou restrinja por aws:SourceVpce / aws:PrincipalOrgID. Para site estático, use CloudFront com OAC.",
      "", "S3.2, S3.3"),
    C("S3-PUBLIC-ACL", "Bucket com ACL pública", Severity.CRITICAL, "storage",
      "ACL para AllUsers ou AuthenticatedUsers expõe objetos a qualquer um.",
      "Use object_ownership = BucketOwnerEnforced, que desliga ACLs.", "", "S3.2, S3.3",
      terraform='resource "aws_s3_bucket_ownership_controls" "this" {\n  bucket = aws_s3_bucket.this.id\n  rule { object_ownership = "BucketOwnerEnforced" }\n}'),
    C("S3-TLS", "Bucket aceita requisição sem TLS", Severity.MEDIUM, "storage",
      "Sem negar aws:SecureTransport=false, dados podem trafegar em HTTP.",
      "Adicione um Deny para aws:SecureTransport = false na política do bucket.", "2.1.1", "S3.5",
      terraform='statement {\n  effect    = "Deny"\n  actions   = ["s3:*"]\n  resources = [bucket.arn, "${bucket.arn}/*"]\n  principals { type = "*" identifiers = ["*"] }\n  condition {\n    test     = "Bool"\n    variable = "aws:SecureTransport"\n    values   = ["false"]\n  }\n}'),
    # Computação e dados
    C("EC2-EBS-DEFAULT-ENCRYPTION", "Criptografia padrão do EBS desligada", Severity.MEDIUM, "compute",
      "Volume e snapshot criados sem criptografia podem vazar dados se compartilhados por engano.",
      "Ative a criptografia padrão do EBS em cada região.", "2.2.1", "EC2.7",
      "aws ec2 enable-ebs-encryption-by-default",
      'resource "aws_ebs_encryption_by_default" "this" {\n  enabled = true\n}'),
    C("EC2-IMDSV2", "Instância aceita IMDSv1", Severity.MEDIUM, "compute",
      "Com IMDSv1, uma falha de SSRF na aplicação entrega as credenciais do papel da instância.",
      "Exija IMDSv2 (http_tokens = required).", "5.6", "EC2.8",
      "aws ec2 modify-instance-metadata-options --instance-id ID --http-tokens required",
      'metadata_options {\n  http_tokens = "required"\n}'),
    C("RDS-ENCRYPTION", "Banco RDS sem criptografia em repouso", Severity.HIGH, "data",
      "Snapshot sem criptografia pode ser copiado ou compartilhado legível.",
      "Crie a instância com storage_encrypted = true (instância existente exige restaurar de snapshot criptografado).",
      "2.3.1", "RDS.3", terraform="storage_encrypted = true"),
    C("RDS-PUBLIC", "Banco RDS acessível pela internet", Severity.CRITICAL, "data",
      "Banco com endereço público fica exposto a força bruta e a vulnerabilidades do motor.",
      "Desligue publicly_accessible e acesse por VPN, bastion ou SSM.", "2.3.3", "RDS.2",
      "aws rds modify-db-instance --db-instance-identifier ID --no-publicly-accessible --apply-immediately",
      "publicly_accessible = false"),
    # Registro e monitoramento
    C("CT-MULTIREGION", "CloudTrail sem trilha multirregião", Severity.HIGH, "logging",
      "Sem trilha em todas as regiões, um atacante age numa região que ninguém registra.",
      "Crie uma trilha multirregião com eventos de gerenciamento de leitura e escrita.", "3.1", "CloudTrail.1",
      "aws cloudtrail create-trail --name org --s3-bucket-name BUCKET --is-multi-region-trail && aws cloudtrail start-logging --name org",
      'resource "aws_cloudtrail" "this" {\n  name                          = "conta"\n  s3_bucket_name                = aws_s3_bucket.trail.id\n  is_multi_region_trail         = true\n  include_global_service_events = true\n  enable_log_file_validation    = true\n  kms_key_id                    = aws_kms_key.trail.arn\n}'),
    C("CT-LOG-VALIDATION", "CloudTrail sem validação de integridade", Severity.MEDIUM, "logging",
      "Sem os arquivos de digest, não há como provar que o log não foi alterado depois do incidente.",
      "Ative enable_log_file_validation.", "3.2", "CloudTrail.4",
      "aws cloudtrail update-trail --name TRILHA --enable-log-file-validation", "enable_log_file_validation = true"),
    C("CT-KMS", "CloudTrail sem criptografia KMS", Severity.LOW, "logging",
      "Com KMS, ler o log exige permissão na chave além do bucket.",
      "Configure kms_key_id na trilha.", "3.5", "CloudTrail.2", terraform="kms_key_id = aws_kms_key.trail.arn"),
    C("CONFIG-ENABLED", "AWS Config desligado", Severity.MEDIUM, "logging",
      "Sem o Config não há histórico de quem mudou qual configuração e quando.",
      "Ative o gravador do AWS Config em todas as regiões.", "3.3", "Config.1"),
    C("KMS-ROTATION", "Chave KMS sem rotação automática", Severity.MEDIUM, "logging",
      "Rotação limita quanto dado fica protegido pelo mesmo material de chave.",
      "Ative a rotação anual da chave simétrica gerenciada pelo cliente.", "3.6", "KMS.4",
      "aws kms enable-key-rotation --key-id ID", "enable_key_rotation = true"),
    C("VPC-FLOW-LOGS", "VPC sem flow logs", Severity.MEDIUM, "network",
      "Sem flow logs não dá para reconstruir conexões durante uma investigação.",
      "Ative flow logs (pelo menos tráfego rejeitado) em cada VPC.", "3.7", "EC2.6",
      "aws ec2 create-flow-logs --resource-type VPC --resource-ids VPC --traffic-type REJECT --log-destination-type s3 --log-destination ARN",
      'resource "aws_flow_log" "this" {\n  vpc_id               = aws_vpc.this.id\n  traffic_type         = "REJECT"\n  log_destination_type = "s3"\n  log_destination      = aws_s3_bucket.logs.arn\n}'),
    # Rede
    C("SG-ADMIN-PORTS-V4", "SSH ou RDP aberto para 0.0.0.0/0", Severity.HIGH, "network",
      "Porta de administração exposta recebe varredura e força bruta minutos depois de abrir.",
      "Restrinja a origem ao IP da VPN ou troque o acesso por SSM Session Manager.", "5.2", "EC2.53",
      "aws ec2 revoke-security-group-ingress --group-id SG --protocol tcp --port 22 --cidr 0.0.0.0/0"),
    C("SG-ADMIN-PORTS-V6", "SSH ou RDP aberto para ::/0", Severity.HIGH, "network",
      "Mesmo risco do IPv4, e muitas vezes esquecido porque ninguém olha a regra IPv6.",
      "Remova a regra ::/0 das portas 22 e 3389.", "5.3", "EC2.54"),
    C("SG-DB-PORTS-OPEN", "Porta de banco de dados aberta para a internet", Severity.HIGH, "network",
      "MySQL, PostgreSQL, Redis, MongoDB e Elasticsearch expostos são alvo de sequestro de dados automatizado.",
      "Permita só o security group da aplicação como origem.", "", "EC2.19"),
    C("SG-ALL-OPEN", "Security group libera todo o tráfego da internet", Severity.CRITICAL, "network",
      "Todas as portas abertas para 0.0.0.0/0 expõem qualquer serviço que subir na máquina.",
      "Libere só as portas necessárias, para as origens necessárias.", "", "EC2.18"),
    C("SG-DEFAULT-RULES", "Security group padrão da VPC com regras", Severity.MEDIUM, "network",
      "Recurso criado sem SG explícito cai no padrão; se ele permite tráfego, a exposição é acidental.",
      "Remova todas as regras de entrada e saída do SG padrão.", "5.4", "EC2.2",
      terraform='resource "aws_default_security_group" "default" {\n  vpc_id = aws_vpc.this.id\n  # sem blocos ingress/egress: tudo negado\n}'),
]}


@dataclass
class Finding:
    check_id: str
    resource: str
    detail: str
    region: str = "global"
    evidence: dict = field(default_factory=dict)
    location: str = ""  # arquivo:linha, quando vem de Terraform

    @property
    def check(self) -> Check:
        return CATALOG[self.check_id]

    @property
    def severity(self) -> Severity:
        return self.check.severity

    def to_dict(self) -> dict:
        c = self.check
        return {
            **asdict(self),
            "title": c.title,
            "severity": c.severity.label,
            "area": c.area,
            "cis": c.cis,
            "cis_v5": c.cis_v5,
            "securityhub": c.securityhub,
            "why": c.why,
            "fix": c.fix,
            "cli": c.cli,
            "terraform": c.terraform,
        }


WEIGHT = {Severity.CRITICAL: 25, Severity.HIGH: 10, Severity.MEDIUM: 4, Severity.LOW: 1, Severity.INFO: 0}


def risk_score(findings: list[Finding]) -> int:
    """0 = nada encontrado, 100 = teto. Crítico pesa muito mais que vários baixos."""
    return min(100, sum(WEIGHT[f.severity] for f in findings))


def grade(score: int) -> str:
    for limit, letter in ((0, "A"), (10, "B"), (30, "C"), (60, "D")):
        if score <= limit:
            return letter
    return "F"
