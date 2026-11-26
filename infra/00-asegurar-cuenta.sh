#!/usr/bin/env bash
# 00 - Asegurar la cuenta AWS ANTES de desplegar (pauta 4.3)
#   * MFA root: SOLO por consola (no existe API). Este script lo verifica.
#   * Grupo IAM administrativo con mínimo privilegio + MFA obligatorio
#   * Alerta de presupuesto (AWS Budgets)
set -euo pipefail
source "$(dirname "$0")/vars.sh"
ACCOUNT_ID=$(aws sts get-caller-identity --query Account --output text)
save ACCOUNT_ID "$ACCOUNT_ID"

echo "== Verificando MFA de la cuenta root"
MFA=$(aws iam get-account-summary --query 'SummaryMap.AccountMFAEnabled' --output text)
[[ "$MFA" == "1" ]] && echo "  OK: root con MFA" || echo "  !! Active MFA en root: Consola > Credenciales de seguridad > MFA"

echo "== Política: denegar todo sin MFA (se adjunta al grupo de operadores)"
cat > /tmp/inka-require-mfa.json <<'JSON'
{
  "Version": "2012-10-17",
  "Statement": [
    {"Sid": "AllowSelfMFAManagement", "Effect": "Allow",
     "Action": ["iam:GetUser","iam:ListMFADevices","iam:ListVirtualMFADevices","iam:CreateVirtualMFADevice",
                "iam:EnableMFADevice","iam:ResyncMFADevice","iam:ChangePassword","iam:GetAccountPasswordPolicy"],
     "Resource": ["arn:aws:iam::*:user/${aws:username}","arn:aws:iam::*:mfa/*"]},
    {"Sid": "DenyAllWithoutMFA", "Effect": "Deny",
     "NotAction": ["iam:GetUser","iam:ListMFADevices","iam:ListVirtualMFADevices","iam:CreateVirtualMFADevice",
                   "iam:EnableMFADevice","iam:ResyncMFADevice","iam:ChangePassword","sts:GetSessionToken"],
     "Resource": "*",
     "Condition": {"BoolIfExists": {"aws:MultiFactorAuthPresent": "false"}}}
  ]
}
JSON

echo "== Política de mínimo privilegio para operar el proyecto (EC2/VPC/CloudTrail/Budgets en la región)"
cat > /tmp/inka-operator.json <<JSON
{
  "Version": "2012-10-17",
  "Statement": [
    {"Sid": "EC2VPCRegion", "Effect": "Allow", "Action": ["ec2:*"], "Resource": "*",
     "Condition": {"StringEquals": {"aws:RequestedRegion": "${AWS_REGION}"}}},
    {"Sid": "Trail", "Effect": "Allow",
     "Action": ["cloudtrail:Describe*","cloudtrail:Get*","cloudtrail:List*","cloudtrail:LookupEvents",
                "cloudtrail:CreateTrail","cloudtrail:StartLogging","cloudtrail:UpdateTrail"], "Resource": "*"},
    {"Sid": "TrailBucket", "Effect": "Allow",
     "Action": ["s3:CreateBucket","s3:PutBucketPolicy","s3:GetBucketPolicy","s3:PutBucketPublicAccessBlock",
                "s3:PutEncryptionConfiguration","s3:ListBucket","s3:GetObject"],
     "Resource": ["arn:aws:s3:::inka-g${GRUPO}-cloudtrail-*","arn:aws:s3:::inka-g${GRUPO}-cloudtrail-*/*"]},
    {"Sid": "ReadOnlyAudit", "Effect": "Allow",
     "Action": ["iam:Get*","iam:List*","iam:GenerateCredentialReport","budgets:ViewBudget","budgets:ModifyBudget",
                "sts:GetCallerIdentity","ssm:GetParameter","ssm:GetParameters"], "Resource": "*"}
  ]
}
JSON

for P in inka-require-mfa inka-operator; do
  ARN="arn:aws:iam::${ACCOUNT_ID}:policy/${P}-g${GRUPO}"
  aws iam get-policy --policy-arn "$ARN" >/dev/null 2>&1 || \
    aws iam create-policy --policy-name "${P}-g${GRUPO}" --policy-document "file:///tmp/${P}.json" >/dev/null
  echo "  [+] política $ARN"
done

aws iam get-group --group-name "inka-g${GRUPO}-operadores" >/dev/null 2>&1 || \
  aws iam create-group --group-name "inka-g${GRUPO}-operadores" >/dev/null
for P in inka-require-mfa inka-operator; do
  aws iam attach-group-policy --group-name "inka-g${GRUPO}-operadores" \
    --policy-arn "arn:aws:iam::${ACCOUNT_ID}:policy/${P}-g${GRUPO}"
done
echo "  [+] grupo inka-g${GRUPO}-operadores (agregue a cada integrante: aws iam add-user-to-group ...)"

echo "== Política de contraseñas"
aws iam update-account-password-policy --minimum-password-length 14 --require-symbols --require-numbers \
  --require-uppercase-characters --require-lowercase-characters --max-password-age 90 --password-reuse-prevention 5

echo "== AWS Budgets: alerta al 80% real y 100% pronosticado de ${BUDGET_USD} USD"
cat > /tmp/inka-budget.json <<JSON
{"BudgetName":"inka-g${GRUPO}-capa-gratuita","BudgetLimit":{"Amount":"${BUDGET_USD}","Unit":"USD"},
 "TimeUnit":"MONTHLY","BudgetType":"COST"}
JSON
cat > /tmp/inka-notif.json <<JSON
[{"Notification":{"NotificationType":"ACTUAL","ComparisonOperator":"GREATER_THAN","Threshold":80,"ThresholdType":"PERCENTAGE"},
  "Subscribers":[{"SubscriptionType":"EMAIL","Address":"${BUDGET_EMAIL}"}]},
 {"Notification":{"NotificationType":"FORECASTED","ComparisonOperator":"GREATER_THAN","Threshold":100,"ThresholdType":"PERCENTAGE"},
  "Subscribers":[{"SubscriptionType":"EMAIL","Address":"${BUDGET_EMAIL}"}]}]
JSON
aws budgets create-budget --account-id "$ACCOUNT_ID" --budget file:///tmp/inka-budget.json \
  --notifications-with-subscribers file:///tmp/inka-notif.json 2>/dev/null && echo "  [+] budget creado" || echo "  (budget ya existía)"

echo "== Cifrado EBS por defecto en la región"
aws ec2 enable-ebs-encryption-by-default --region "$AWS_REGION" --query EbsEncryptionByDefault
echo "Listo. Recuerde: MFA en root y en cada usuario IAM (consola)."
