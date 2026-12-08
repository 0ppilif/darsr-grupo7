#!/usr/bin/env bash
# 06 - Despliegue no interactivo desde CloudShell (o cualquier máquina con la llave .pem):
#   aprovisiona la web, instala la BD vía bastión, genera secretos y /etc/inka/inka.ini,
#   y cierra el proxy temporal. Los secretos quedan SOLO en ~/inka-secretos-g$GRUPO.txt (0600).
#   Uso:  export GRUPO=7; bash infra/06-desplegar.sh
set -euo pipefail
source "$(dirname "$0")/vars.sh"
export AWS_DEFAULT_REGION="$AWS_REGION"
cd "$(dirname "$0")/.."

KEY="infra/../${KEY_NAME}.pem"; [[ -f "$KEY" ]] || KEY="${KEY_NAME}.pem"
[[ -f "$KEY" ]] || { echo "No se encuentra ${KEY_NAME}.pem"; exit 1; }
SSHO=(-i "$KEY" -o StrictHostKeyChecking=accept-new -o ConnectTimeout=10 -o ServerAliveInterval=30)
WEB="ubuntu@${WEB_IP}"
DBH="ubuntu@10.${GRUPO}.2.10"
JUMP=(-o "ProxyCommand=ssh ${SSHO[*]} -W %h:%p ${WEB}")
SECRETS="$HOME/inka-secretos-g${GRUPO}.txt"

echo "== Esperando SSH en la web ${WEB_IP}"
for i in $(seq 1 30); do ssh "${SSHO[@]}" "$WEB" true 2>/dev/null && break; sleep 10; done

echo "== [E7] Aprovisionando la web (Apache, PHP, TLS, cabeceras, logs)"
scp "${SSHO[@]}" infra/provision-web.sh "$WEB":
ssh "${SSHO[@]}" "$WEB" "sudo GRUPO=${GRUPO} REPO_URL=${REPO_URL} bash provision-web.sh" > "$HOME/log-provision-web.txt" 2>&1 \
  || { echo "Falló provision-web: ver ~/log-provision-web.txt"; tail -20 "$HOME/log-provision-web.txt"; exit 1; }
tail -2 "$HOME/log-provision-web.txt"

echo "== [E5] Instalando MariaDB en la BD privada vía bastión"
APP_PASS=$(openssl rand -base64 30 | tr -d '/+=' | cut -c1-24)
for i in $(seq 1 30); do ssh "${SSHO[@]}" "${JUMP[@]}" "$DBH" true 2>/dev/null && break; sleep 10; done
scp "${SSHO[@]}" "${JUMP[@]}" database/inka_db.sql database/hardening.sql.template infra/provision-db.sh "$DBH":
ssh "${SSHO[@]}" "${JUMP[@]}" "$DBH" "sudo GRUPO=${GRUPO} APP_PASS='${APP_PASS}' bash provision-db.sh" > "$HOME/log-provision-db.txt" 2>&1 \
  || { echo "Falló provision-db: ver ~/log-provision-db.txt"; grep -v DB_PASS "$HOME/log-provision-db.txt" | tail -20; exit 1; }
sed -i 's/DB_PASS = .*/DB_PASS = (oculto, ver inka-secretos)/' "$HOME/log-provision-db.txt"
grep -A8 "SHOW GRANTS\|Grants for" "$HOME/log-provision-db.txt" | head -12 || true

echo "== Generando administrador del panel (bcrypt + TOTP) e /etc/inka/inka.ini"
ADMIN_USER="admin.inka"
ADMIN_PASS=$(openssl rand -base64 30 | tr -d '/+=' | cut -c1-18)
TOTP=$(head -c 20 /dev/urandom | base32 | tr -d '=' | cut -c1-32)
HASH=$(ssh "${SSHO[@]}" "$WEB" "P='${ADMIN_PASS}' php -r 'echo password_hash(getenv(\"P\"), PASSWORD_BCRYPT, [\"cost\"=>12]);'")
ssh "${SSHO[@]}" "$WEB" "sudo tee /etc/inka/inka.ini >/dev/null && sudo chown root:www-data /etc/inka/inka.ini && sudo chmod 640 /etc/inka/inka.ini" <<INI
; /etc/inka/inka.ini — generado por infra/06-desplegar.sh. NO subir a Git.
DB_HOST = 10.${GRUPO}.2.10
DB_PORT = 3306
DB_NAME = inka_g${GRUPO}
DB_USER = inka_app
DB_PASS = ${APP_PASS}
DB_SSL = 0
DB_SSL_CA =
ADMIN_USER = ${ADMIN_USER}
ADMIN_PASS_HASH = "${HASH}"
ADMIN_TOTP_SECRET = ${TOTP}
INI
umask 077
cat > "$SECRETS" <<SEC
Secretos del despliegue grupo ${GRUPO} ($(date -Is)). NO subir a Git ni compartir.
Panel admin: https://${WEB_IP}/login.php
  Usuario : ${ADMIN_USER}
  Clave   : ${ADMIN_PASS}
  TOTP    : ${TOTP}   (agregar en Google/Microsoft Authenticator como clave manual)
  otpauth://totp/EmpresaINKA:${ADMIN_USER}?secret=${TOTP}&issuer=EmpresaINKA
BD inka_app (solo desde 10.${GRUPO}.1.0/24): ${APP_PASS}
SEC
echo "  [+] secretos guardados en $SECRETS (0600)"

echo "== [E9] Cerrando proxy temporal"
bash infra/05-cerrar-bastion.sh >/dev/null && echo "  [-] regla 8888 eliminada"
ssh "${SSHO[@]}" "$WEB" "sudo systemctl disable --now tinyproxy" 2>/dev/null && echo "  [-] tinyproxy detenido"

echo "== Pruebas rápidas"
echo -n "  HTTP->HTTPS: "; curl -s -o /dev/null -w "%{http_code} %{redirect_url}\n" "http://${WEB_IP}/"
echo -n "  Catálogo   : "; curl -sk "https://${WEB_IP}/index.php" | grep -c "Agregar al carrito" || true
echo -n "  admin.php  : "; curl -sk -o /dev/null -w "%{http_code} %{redirect_url}\n" "https://${WEB_IP}/admin.php"
echo -n "  backup .bak: "; curl -sk -o /dev/null -w "%{http_code}\n" "https://${WEB_IP}/backup/config.php.bak"
echo -n "  3306 desde Internet: "; (timeout 5 bash -c "</dev/tcp/${WEB_IP}/3306" 2>/dev/null && echo "ABIERTO (mal)") || echo "cerrado (bien)"
echo "Listo. Web: https://${WEB_IP}/"
