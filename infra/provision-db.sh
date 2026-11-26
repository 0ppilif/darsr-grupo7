#!/usr/bin/env bash
# Ejecutar EN la instancia de BD (subred privada, sin IP pública), vía bastión:
#   scp -i KEY.pem -J ubuntu@WEB_IP database/inka_db.sql database/hardening.sql.template infra/provision-db.sh ubuntu@10.N.2.10:
#   ssh -i KEY.pem -J ubuntu@WEB_IP ubuntu@10.N.2.10 'sudo GRUPO=N bash provision-db.sh'
# Instala MariaDB usando la web como proxy HTTP (sin NAT Gateway), crea inka_gN, importa el script
# tal como lo entrega el docente y luego aplica el endurecimiento de privilegios.
set -euo pipefail
: "${GRUPO:?Defina GRUPO}"
PROXY="http://10.${GRUPO}.1.10:8888"
DB="inka_g${GRUPO}"

echo "Acquire::http::Proxy \"${PROXY}\";" > /etc/apt/apt.conf.d/95inka-proxy
apt-get update
DEBIAN_FRONTEND=noninteractive apt-get install -y mariadb-server unattended-upgrades
rm -f /etc/apt/apt.conf.d/95inka-proxy        # se retira el proxy tras instalar

# Escuchar solo en la IP privada
cat > /etc/mysql/mariadb.conf.d/60-inka.cnf <<CNF
[mysqld]
bind-address = 10.${GRUPO}.2.10
local_infile = 0
skip_name_resolve = 1
log_warnings = 2
CNF
systemctl restart mariadb

mysql -e "CREATE DATABASE IF NOT EXISTS ${DB} CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;"
mysql "${DB}" < inka_db.sql          # importación directa, como exige la pauta

APP_PASS="${APP_PASS:-$(openssl rand -base64 24 | tr -d '/+=' | cut -c1-24)}"
sed "s/@@N@@/${GRUPO}/g; s/@@APP_PASS@@/${APP_PASS}/g" hardening.sql.template > /root/hardening.sql
mysql < /root/hardening.sql
shred -u /root/hardening.sql

sed -i 's/^#\?PasswordAuthentication.*/PasswordAuthentication no/; s/^#\?PermitRootLogin.*/PermitRootLogin no/' /etc/ssh/sshd_config
systemctl reload ssh

echo
echo "================================================================"
echo " Copie esta clave en /etc/inka/inka.ini (DB_PASS) de la web:"
echo "   DB_PASS = ${APP_PASS}"
echo " y luego ejecute en su máquina: infra/05-cerrar-bastion.sh"
echo "================================================================"
