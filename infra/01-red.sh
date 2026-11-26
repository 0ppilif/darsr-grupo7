#!/usr/bin/env bash
# 01 - VPC 10.N.0.0/16, subred pública 10.N.1.0/24 (web), privada 10.N.2.0/24 (BD), IGW y rutas
set -euo pipefail
source "$(dirname "$0")/vars.sh"
export AWS_DEFAULT_REGION="$AWS_REGION"
AZ=$(aws ec2 describe-availability-zones --query 'AvailabilityZones[0].ZoneName' --output text)

VPC_ID=$(aws ec2 create-vpc --cidr-block "$VPC_CIDR" --tag-specifications "$(tags vpc ${TAG}-vpc)" --query Vpc.VpcId --output text)
aws ec2 modify-vpc-attribute --vpc-id "$VPC_ID" --enable-dns-hostnames
save VPC_ID "$VPC_ID"

SUBNET_PUB=$(aws ec2 create-subnet --vpc-id "$VPC_ID" --cidr-block "$PUB_CIDR" --availability-zone "$AZ" \
  --tag-specifications "$(tags subnet ${TAG}-publica-web)" --query Subnet.SubnetId --output text)
SUBNET_PRIV=$(aws ec2 create-subnet --vpc-id "$VPC_ID" --cidr-block "$PRIV_CIDR" --availability-zone "$AZ" \
  --tag-specifications "$(tags subnet ${TAG}-privada-bd)" --query Subnet.SubnetId --output text)
save SUBNET_PUB "$SUBNET_PUB"; save SUBNET_PRIV "$SUBNET_PRIV"

IGW_ID=$(aws ec2 create-internet-gateway --tag-specifications "$(tags internet-gateway ${TAG}-igw)" \
  --query InternetGateway.InternetGatewayId --output text)
aws ec2 attach-internet-gateway --vpc-id "$VPC_ID" --internet-gateway-id "$IGW_ID"
save IGW_ID "$IGW_ID"

RT_PUB=$(aws ec2 create-route-table --vpc-id "$VPC_ID" --tag-specifications "$(tags route-table ${TAG}-rt-publica)" \
  --query RouteTable.RouteTableId --output text)
aws ec2 create-route --route-table-id "$RT_PUB" --destination-cidr-block 0.0.0.0/0 --gateway-id "$IGW_ID" >/dev/null
aws ec2 associate-route-table --route-table-id "$RT_PUB" --subnet-id "$SUBNET_PUB" >/dev/null
save RT_PUB "$RT_PUB"

# Tabla privada: SOLO ruta local (sin 0.0.0.0/0 -> sin salida ni entrada desde Internet)
RT_PRIV=$(aws ec2 create-route-table --vpc-id "$VPC_ID" --tag-specifications "$(tags route-table ${TAG}-rt-privada)" \
  --query RouteTable.RouteTableId --output text)
aws ec2 associate-route-table --route-table-id "$RT_PRIV" --subnet-id "$SUBNET_PRIV" >/dev/null
save RT_PRIV "$RT_PRIV"

aws ec2 modify-subnet-attribute --subnet-id "$SUBNET_PRIV" --no-map-public-ip-on-launch
echo "Red creada en $AZ."
