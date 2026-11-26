#!/usr/bin/env bash
# ======================================================================
# Variables del grupo. EDITAR ANTES DE EJECUTAR CUALQUIER SCRIPT.
# ======================================================================
export GRUPO="${GRUPO:-N}"                       # número de grupo asignado (ej: 7)
export AWS_REGION="${AWS_REGION:-us-east-1}"
export ADMIN_IP="${ADMIN_IP:-$(curl -s https://checkip.amazonaws.com)/32}"   # IP pública de administración
export BUDGET_EMAIL="${BUDGET_EMAIL:-correo@inacapmail.cl}"
export BUDGET_USD="${BUDGET_USD:-5}"
export KEY_NAME="${KEY_NAME:-inka-g${GRUPO}-key}"
export INSTANCE_TYPE="${INSTANCE_TYPE:-t3.micro}"   # capa gratuita (t2.micro en cuentas antiguas)
export REPO_URL="${REPO_URL:-https://github.com/0ppilif/darsr-grupo${GRUPO}.git}"

export VPC_CIDR="10.${GRUPO}.0.0/16"
export PUB_CIDR="10.${GRUPO}.1.0/24"
export PRIV_CIDR="10.${GRUPO}.2.0/24"
export TAG="inka-g${GRUPO}"

STATE_FILE="$(dirname "${BASH_SOURCE[0]}")/.state-g${GRUPO}"
touch "$STATE_FILE"
# shellcheck disable=SC1090
source "$STATE_FILE"

save() { # save VAR valor  -> persiste IDs de recursos para los siguientes scripts
  sed -i "/^export $1=/d" "$STATE_FILE"; echo "export $1=\"$2\"" >> "$STATE_FILE"; export "$1"="$2"
  echo "  [+] $1=$2"
}

tags() { echo "ResourceType=$1,Tags=[{Key=Name,Value=$2},{Key=Proyecto,Value=$TAG}]"; }

if [[ "$GRUPO" == "N" ]]; then
  echo "ERROR: defina GRUPO (ej: export GRUPO=7) o edite infra/vars.sh" >&2; exit 1
fi
