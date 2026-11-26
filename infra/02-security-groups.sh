#!/usr/bin/env bash
# 02 - Security Groups bajo mínimo privilegio (H-GN-01/02/03)
#   SG web: 80/443 desde Internet, 22 solo desde ADMIN_IP
#   SG bd : 3306 solo desde SG web (+ 22 desde SG web como bastión, se puede cerrar con 05)
set -euo pipefail
source "$(dirname "$0")/vars.sh"
export AWS_DEFAULT_REGION="$AWS_REGION"

SG_WEB=$(aws ec2 create-security-group --vpc-id "$VPC_ID" --group-name "${TAG}-sg-web" \
  --description "INKA web: 80/443 publico, 22 solo admin" --tag-specifications "$(tags security-group ${TAG}-sg-web)" \
  --query GroupId --output text)
save SG_WEB "$SG_WEB"
SG_DB=$(aws ec2 create-security-group --vpc-id "$VPC_ID" --group-name "${TAG}-sg-db" \
  --description "INKA BD: 3306 solo desde SG web" --tag-specifications "$(tags security-group ${TAG}-sg-db)" \
  --query GroupId --output text)
save SG_DB "$SG_DB"

aws ec2 authorize-security-group-ingress --group-id "$SG_WEB" --ip-permissions \
  "IpProtocol=tcp,FromPort=80,ToPort=80,IpRanges=[{CidrIp=0.0.0.0/0,Description=HTTP-redirige-a-HTTPS}]" \
  "IpProtocol=tcp,FromPort=443,ToPort=443,IpRanges=[{CidrIp=0.0.0.0/0,Description=HTTPS}]" \
  "IpProtocol=tcp,FromPort=22,ToPort=22,IpRanges=[{CidrIp=${ADMIN_IP},Description=SSH-admin}]" >/dev/null

aws ec2 authorize-security-group-ingress --group-id "$SG_DB" --ip-permissions \
  "IpProtocol=tcp,FromPort=3306,ToPort=3306,UserIdGroupPairs=[{GroupId=${SG_WEB},Description=MariaDB-desde-web}]" \
  "IpProtocol=tcp,FromPort=22,ToPort=22,UserIdGroupPairs=[{GroupId=${SG_WEB},Description=SSH-via-bastion}]" >/dev/null

# Proxy temporal de paquetes (tinyproxy en la web) solo para instalar MariaDB sin NAT Gateway
aws ec2 authorize-security-group-ingress --group-id "$SG_WEB" --ip-permissions \
  "IpProtocol=tcp,FromPort=8888,ToPort=8888,UserIdGroupPairs=[{GroupId=${SG_DB},Description=TEMP-apt-proxy}]" >/dev/null

aws ec2 describe-security-groups --group-ids "$SG_WEB" "$SG_DB" \
  --query 'SecurityGroups[].{SG:GroupName,Reglas:IpPermissions[].{P:FromPort,Desde:[IpRanges[].CidrIp,UserIdGroupPairs[].GroupId]}}' --output json
