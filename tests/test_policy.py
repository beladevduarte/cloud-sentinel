from cloudsentinel import policy

ADMIN = {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}


def test_admin_detection():
    assert policy.is_admin(ADMIN)
    assert policy.is_admin('{"Statement": {"Effect": "Allow", "Action": ["*"], "Resource": ["*"]}}')
    assert not policy.is_admin({"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "arn:aws:s3:::x/*"}]})
    assert not policy.is_admin({"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*",
                                               "Condition": {"Bool": {"aws:MultiFactorAuthPresent": "true"}}}]})


def test_url_encoded_document():
    assert policy.is_admin("%7B%22Statement%22%3A%5B%7B%22Effect%22%3A%22Allow%22%2C%22Action%22%3A%22*%22%2C%22Resource%22%3A%22*%22%7D%5D%7D")


def test_wildcard_action_matching():
    doc = {"Statement": [{"Effect": "Allow", "Action": "iam:*", "Resource": "*"}]}
    assert policy.allows(doc, "iam:CreatePolicyVersion")
    assert not policy.allows(doc, "s3:GetObject")


def test_explicit_deny_wins():
    doc = {"Statement": [{"Effect": "Allow", "Action": "iam:*", "Resource": "*"},
                         {"Effect": "Deny", "Action": "iam:AttachUserPolicy", "Resource": "*"}]}
    assert not policy.allows(doc, "iam:AttachUserPolicy")


def test_privesc_needs_every_action_of_the_path():
    only_passrole = {"Statement": [{"Effect": "Allow", "Action": "iam:PassRole", "Resource": "*"}]}
    assert policy.privesc([only_passrole]) == []
    with_ec2 = {"Statement": [{"Effect": "Allow", "Action": "ec2:RunInstances", "Resource": "*"}]}
    paths = [name for name, _ in policy.privesc([only_passrole, with_ec2])]
    assert paths == ["PassRole + EC2"]


def test_privesc_ignores_scoped_passrole_and_admins():
    scoped = {"Statement": [{"Effect": "Allow", "Action": ["iam:PassRole", "ec2:RunInstances"],
                             "Resource": "arn:aws:iam::111111111111:role/app"}]}
    assert policy.privesc([scoped]) == []
    assert policy.privesc([ADMIN]) == []


def test_notaction_poweruser_still_has_lambda_path():
    power = {"Statement": [{"Effect": "Allow", "NotAction": ["iam:*", "organizations:*"], "Resource": "*"}]}
    names = [n for n, _ in policy.privesc([power])]
    assert "alterar código de Lambda" in names
    assert "PassRole + EC2" not in names


def test_trust_issues():
    public = {"Statement": [{"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "sts:AssumeRole"}]}
    assert policy.trust_issues(public, "111111111111")[0][0] == "IAM-TRUST-PUBLIC"

    oidc = {"Statement": [{"Effect": "Allow", "Principal": {"Federated": "arn:aws:iam::1:oidc-provider/token.actions.githubusercontent.com"},
                           "Action": "sts:AssumeRoleWithWebIdentity",
                           "Condition": {"StringLike": {"token.actions.githubusercontent.com:sub": "repo:*"}}}]}
    assert policy.trust_issues(oidc, "1")[0][0] == "IAM-TRUST-OIDC-UNSCOPED"
    oidc["Statement"][0]["Condition"]["StringLike"]["token.actions.githubusercontent.com:sub"] = "repo:org/app:ref:refs/heads/main"
    assert policy.trust_issues(oidc, "1") == []

    vendor = {"Statement": [{"Effect": "Allow", "Principal": {"AWS": "222222222222"}, "Action": "sts:AssumeRole"}]}
    assert policy.trust_issues(vendor, "111111111111")[0][0] == "IAM-TRUST-NO-EXTERNALID"
    assert policy.trust_issues(vendor, "222222222222") == []  # mesma conta
    vendor["Statement"][0]["Condition"] = {"StringEquals": {"sts:ExternalId": "abc"}}
    assert policy.trust_issues(vendor, "111111111111") == []


def test_bucket_policy_helpers():
    doc = {"Statement": [
        {"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "*"},
        {"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "*",
         "Condition": {"StringEquals": {"aws:SourceVpce": "vpce-1"}}},
        {"Effect": "Deny", "Principal": "*", "Action": "s3:*", "Resource": "*",
         "Condition": {"Bool": {"aws:SecureTransport": "false"}}},
    ]}
    assert len(policy.public_statements(doc)) == 1
    assert policy.denies_insecure_transport(doc)


def test_deny_on_one_resource_does_not_hide_escalation():
    doc = {"Statement": [
        {"Effect": "Allow", "Action": "iam:CreatePolicyVersion", "Resource": "*"},
        {"Effect": "Deny", "Action": "iam:CreatePolicyVersion", "Resource": "arn:aws:iam::111122223333:policy/uma-so"},
    ]}
    assert [name for name, _ in policy.privesc([doc])] == ["nova versão de política"]


def test_deny_in_another_policy_of_the_same_identity_wins():
    allow = {"Statement": [{"Effect": "Allow", "Action": "iam:CreatePolicyVersion", "Resource": "*"}]}
    deny = {"Statement": [{"Effect": "Deny", "Action": "iam:*", "Resource": "*"}]}
    assert policy.privesc([allow])
    assert policy.privesc([allow, deny]) == []


def test_service_and_action_wildcard_is_admin():
    assert policy.is_admin({"Statement": [{"Effect": "Allow", "Action": "*:*", "Resource": "*"}]})
