#!/usr/bin/env bash
# 05 - Aislamiento definitivo: elimina el proxy temporal de paquetes y (opcional) el SSH vía bastión a la BD.
#   ./05-cerrar-bastion.sh            -> quita regla 8888 (proxy apt)
#   ./05-cerrar-bastion.sh --sin-ssh  -> además quita 22 en SG BD (queda SOLO 3306 desde SG web)
set -euo pipefail
source "$(dirname "$0")/vars.sh"
export AWS_DEFAULT_REGION="$AWS_REGION"

aws ec2 revoke-security-group-ingress --group-id "$SG_WEB" --ip-permissions \
  "IpProtocol=tcp,FromPort=8888,ToPort=8888,UserIdGroupPairs=[{GroupId=${SG_DB}}]" >/dev/null && echo "  [-] regla 8888 eliminada"

if [[ "${1:-}" == "--sin-ssh" ]]; then
  aws ec2 revoke-security-group-ingress --group-id "$SG_DB" --ip-permissions \
    "IpProtocol=tcp,FromPort=22,ToPort=22,UserIdGroupPairs=[{GroupId=${SG_WEB}}]" >/dev/null && echo "  [-] SSH a BD eliminado"
fi
echo "Recuerde detener tinyproxy en la web:  sudo systemctl disable --now tinyproxy"
aws ec2 describe-security-groups --group-ids "$SG_WEB" "$SG_DB" --query 'SecurityGroups[].[GroupName,IpPermissions]' --output json
