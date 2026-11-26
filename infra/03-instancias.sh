#!/usr/bin/env bash
# 03 - Instancias EC2 (capa gratuita) con EBS cifrado e IMDSv2 obligatorio
#   web: subred pública con IP pública
#   bd : subred privada SIN IP pública
set -euo pipefail
source "$(dirname "$0")/vars.sh"
export AWS_DEFAULT_REGION="$AWS_REGION"

AMI=$(aws ssm get-parameter --name /aws/service/canonical/ubuntu/server/24.04/stable/current/amd64/hvm/ebs-gp3/ami-id \
  --query Parameter.Value --output text)
save AMI "$AMI"

if ! aws ec2 describe-key-pairs --key-names "$KEY_NAME" >/dev/null 2>&1; then
  aws ec2 create-key-pair --key-name "$KEY_NAME" --key-type ed25519 --query KeyMaterial --output text > "${KEY_NAME}.pem"
  chmod 400 "${KEY_NAME}.pem"; echo "  [+] llave ${KEY_NAME}.pem (NO subir a Git)"
fi

BDM='[{"DeviceName":"/dev/sda1","Ebs":{"VolumeSize":8,"VolumeType":"gp3","Encrypted":true,"DeleteOnTermination":true}}]'
META='HttpTokens=required,HttpEndpoint=enabled,HttpPutResponseHopLimit=1'

WEB_ID=$(aws ec2 run-instances --image-id "$AMI" --instance-type "$INSTANCE_TYPE" --key-name "$KEY_NAME" \
  --subnet-id "$SUBNET_PUB" --security-group-ids "$SG_WEB" --associate-public-ip-address \
  --private-ip-address "10.${GRUPO}.1.10" --block-device-mappings "$BDM" --metadata-options "$META" \
  --tag-specifications "$(tags instance ${TAG}-web)" "$(tags volume ${TAG}-web-ebs)" \
  --query 'Instances[0].InstanceId' --output text)
save WEB_ID "$WEB_ID"

DB_ID=$(aws ec2 run-instances --image-id "$AMI" --instance-type "$INSTANCE_TYPE" --key-name "$KEY_NAME" \
  --subnet-id "$SUBNET_PRIV" --security-group-ids "$SG_DB" --no-associate-public-ip-address \
  --private-ip-address "10.${GRUPO}.2.10" --block-device-mappings "$BDM" --metadata-options "$META" \
  --tag-specifications "$(tags instance ${TAG}-db)" "$(tags volume ${TAG}-db-ebs)" \
  --query 'Instances[0].InstanceId' --output text)
save DB_ID "$DB_ID"

aws ec2 wait instance-running --instance-ids "$WEB_ID" "$DB_ID"
WEB_IP=$(aws ec2 describe-instances --instance-ids "$WEB_ID" --query 'Reservations[0].Instances[0].PublicIpAddress' --output text)
save WEB_IP "$WEB_IP"
save DB_PRIV_IP "10.${GRUPO}.2.10"

echo
echo "Web: ssh -i ${KEY_NAME}.pem ubuntu@${WEB_IP}"
echo "BD : ssh -i ${KEY_NAME}.pem -J ubuntu@${WEB_IP} ubuntu@10.${GRUPO}.2.10"
aws ec2 describe-volumes --filters Name=attachment.instance-id,Values="$WEB_ID","$DB_ID" \
  --query 'Volumes[].{Vol:VolumeId,Cifrado:Encrypted,KMS:KmsKeyId}' --output table
