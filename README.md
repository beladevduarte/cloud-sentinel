# Cloud Sentinel

[![ci](https://github.com/beladevduarte/cloud-sentinel/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/beladevduarte/cloud-sentinel/actions/workflows/ci.yml)
[![terraform](https://github.com/beladevduarte/cloud-sentinel/actions/workflows/terraform.yml/badge.svg?branch=main)](https://github.com/beladevduarte/cloud-sentinel/actions/workflows/terraform.yml)

> *AWS security posture audit for live accounts and Terraform plans, mapped to the CIS AWS Foundations Benchmark, with IAM privilege escalation detection. Python, boto3, Terraform and GitHub Actions.*

![Relatório do Cloud Sentinel com nota F: papel OIDC sem restrição, acesso administrativo e escalada de privilégio](docs/telas/relatorio.png)

Auditoria de postura de segurança na AWS, em dois momentos:

- **Antes do deploy**, lendo o plano do Terraform no pull request. O achado aparece com arquivo e linha, direto na aba de segurança do GitHub (SARIF), e o merge pode ser bloqueado por severidade.
- **Depois do deploy**, lendo a conta real com um papel somente leitura assumido por OIDC, sem nenhuma chave de acesso guardada no repositório.

As mesmas regras rodam nos dois casos, mapeadas no **CIS AWS Foundations Benchmark v5.0.0 e v3.0.0** e nos controles equivalentes do **AWS Security Hub**. Cada achado diz por que importa e traz a correção em AWS CLI e em Terraform.

## O resultado

O repositório traz dois laboratórios em Terraform, um com erros reais de configuração e outro corrigido. A cada PR, o pipeline gera o plano dos dois e passa no scanner:

| | Nota | Crítica | Alta | Média | Baixa |
| --- | --- | --- | --- | --- | --- |
| `lab-vulneravel` | **F** | 5 | 9 | 7 | 2 |
| `lab-corrigido` | **A** | 0 | 0 | 0 | 0 |

Se o scanner deixar passar o vulnerável, ou acusar o corrigido, o CI quebra. A imagem acima é o relatório gerado por essa execução.

## O que verifica

| Área | Verificações |
| --- | --- |
| Identidade | root com chave ou sem MFA (CIS 1.4, 1.5), política de senha (1.8, 1.9), console sem MFA (1.10), credencial parada há 45 dias (1.12), chave com mais de 90 dias (1.14), política direto no usuário (1.15), `*:*` (1.16), Access Analyzer (1.20) |
| Escalada de privilégio | 18 combinações conhecidas que deixam uma identidade virar administradora sem nenhuma política dizer "admin": `iam:PassRole` + `ec2:RunInstances`, `iam:CreatePolicyVersion`, `lambda:UpdateFunctionCode` e outras |
| Confiança entre contas | papel que qualquer conta pode assumir, OIDC do GitHub sem restrição de repositório, papel de fornecedor sem `sts:ExternalId` (confused deputy) |
| Armazenamento | Block Public Access (2.1.4), política e ACL públicas, bucket que aceita HTTP (2.1.1) |
| Rede | SSH/RDP abertos em IPv4 e IPv6 (5.2, 5.3), portas de banco expostas, security group com tudo liberado, SG padrão com regras (5.4), VPC sem flow logs (3.7) |
| Computação e dados | IMDSv1 (5.6), EBS sem criptografia padrão (2.2.1), RDS público (2.3.3) ou sem criptografia (2.3.1) |
| Registro | CloudTrail multirregião (3.1), validação de integridade (3.2), KMS na trilha (3.5), AWS Config (3.3), rotação de chave KMS (3.6) |

`cloud-sentinel checks` lista as 32 verificações com severidade e referência.

### Por que além do CIS

O CIS cobre configuração, mas não vê o caminho. Uma política com `iam:PassRole` e `ec2:RunInstances` em `Resource: *` passa em qualquer checklist e mesmo assim deixa quem a tem subir uma instância com papel de administrador e ler a credencial no metadata. A análise de escalada olha a **soma** das políticas de cada identidade (diretas, inline e de grupo) contra os caminhos documentados pela Rhino Security Labs. `PassRole` restrito a um papel específico não é sinalizado: é decisão de projeto, não brecha.

O mesmo vale para a confiança OIDC do GitHub: sem condição em `token.actions.githubusercontent.com:sub`, **qualquer repositório do GitHub** pode assumir o papel. É um erro comum e sai como crítico.

### Como evita falso positivo

- Statement com `Condition` é tratado como restrito. O scanner aponta o que é perigoso com certeza, não o que pode ser.
- O Block Public Access da conta neutraliza ACL e política públicas do bucket, e o relatório leva isso em conta.
- Campo desconhecido não vira achado: o plano do Terraform não diz se o root tem MFA, então essa verificação só roda na conta real.
- `--ignore CHECK_ID` registra exceções aceitas.

## Uso

```bash
pip install .
```

### No plano do Terraform

```bash
terraform plan -out plano.tfplan
terraform show -json plano.tfplan > plano.json
cloud-sentinel plan plano.json --tf-dir . -o sarif=resultado.sarif -o md --fail-on high
```

Sai com código 2 se houver achado na severidade indicada ou acima, o que bloqueia o pipeline.

### Na conta AWS

```bash
cloud-sentinel audit --profile auditoria -o html=relatorio.html -o json=relatorio.json
```

Precisa só de leitura: as políticas gerenciadas `SecurityAudit` e `ViewOnlyAccess`. Permissão negada numa parte não interrompe a auditoria; aparece no fim do relatório como "partes não verificadas".

### Formatos

| Formato | Para quê |
| --- | --- |
| `sarif` | aba Security do GitHub, com arquivo e linha quando vem do Terraform |
| `md` | resumo do job e comentário de PR |
| `html` | relatório para gestão: nota de A a F, achados por área, correção de cada um |
| `json` | integração com outras ferramentas |

A nota vem de um risco de 0 a 100 em que crítico pesa 25, alto 10, médio 4 e baixo 1: um único bucket público pesa mais que uma dúzia de avisos de rotação.

## Pipeline

| Workflow | O que faz |
| --- | --- |
| `ci.yml` | lint e testes, incluindo a coleta contra uma conta simulada pelo [moto](https://github.com/getmoto/moto) |
| `terraform.yml` | `terraform fmt` e `validate`; gera o plano dos dois laboratórios sem credencial real e passa no scanner. O vulnerável **tem** que reprovar e o corrigido **tem** que sair limpo, o que testa as regras contra o provider real. O SARIF do vulnerável vai para a aba Security |
| `audit.yml` | auditoria semanal da conta real, só se `AWS_AUDIT_ROLE_ARN` estiver definida |

### Auditoria contínua sem chave guardada

```bash
cd terraform/audit-role
terraform init && terraform apply -var github_repo=dono/repositorio
```

Crie a variável `AWS_AUDIT_ROLE_ARN` no repositório com o ARN da saída. O papel só aceita o token OIDC do branch `main` do repositório indicado, dura no máximo uma hora e só lê.

## Laboratório

`terraform/lab-vulneravel` reúne erros reais de configuração: bucket de relatórios público por política e ACL, SSH aberto, PostgreSQL exposto, banco RDS público e sem criptografia, IMDSv1, trilha de uma região só, papel de CI que qualquer repositório assume e que ainda escala privilégio, fornecedor sem ExternalId, usuário com AdministratorAccess. `terraform/lab-corrigido` é o mesmo ambiente corrigido. Compare os dois para ver cada correção.

Os laboratórios só passam por `terraform plan` com credenciais falsas. **Não aplique o vulnerável em conta nenhuma.**

## Estrutura

```
cloudsentinel/
  findings.py   catálogo: severidade, CIS, Security Hub, correção em CLI e Terraform
  policy.py     leitura de políticas IAM: admin, escalada, confiança, acesso público
  rules.py      verificações sobre o inventário normalizado
  aws.py        coleta somente leitura via boto3
  terraform.py  plano do Terraform para o mesmo inventário, com arquivo e linha
  report.py     JSON, SARIF, Markdown e HTML
  cli.py        audit, plan, checks
terraform/
  lab-vulneravel/  lab-corrigido/  audit-role/
```

## Limites

- A avaliação de política é simplificada: não resolve SCPs, permissions boundaries nem políticas de recurso cruzadas. Para prova formal de acesso, use o IAM Access Analyzer junto.
- No plano do Terraform, valores só conhecidos após o apply (ARN gerado, por exemplo) são resolvidos pela referência entre recursos; política montada com valor desconhecido não é analisada.
- Os relatórios trazem o número na v5.0.0, a mais nova com suporte no Security Hub, e na v3.0.0. A numeração citada nas tabelas deste README é a da v3.0.0. A v6.0.0 ainda não está mapeada.

## Licença

Todos os direitos reservados. O código está público para leitura e avaliação; para reutilizar, peça autorização. Veja o arquivo [LICENSE](LICENSE).
