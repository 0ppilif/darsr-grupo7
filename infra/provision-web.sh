#!/usr/bin/env bash
# Ejecutar EN la instancia web:  sudo GRUPO=7 bash provision-web.sh [dominio-duckdns-opcional]
# Instala Apache+PHP, despliega la plataforma remediada, TLS, cabeceras, logs de auditoría
# y un proxy temporal (tinyproxy) para que la BD privada instale paquetes sin NAT Gateway.
set -euo pipefail
: "${GRUPO:?Defina GRUPO}"
DOMAIN="${1:-}"
REPO_URL="${REPO_URL:-https://github.com/matias725/desarrollo-ti-.git}"

apt-get update
DEBIAN_FRONTEND=noninteractive apt-get -y upgrade
DEBIAN_FRONTEND=noninteractive apt-get install -y apache2 php libapache2-mod-php php-mysql php-mbstring mariadb-client \
  git openssl tinyproxy unattended-upgrades fail2ban

# --- Proxy temporal para la BD (solo 10.N.2.0/24) ---
sed -i "s/^#\?Allow .*/Allow 10.${GRUPO}.2.0\/24/" /etc/tinyproxy/tinyproxy.conf
grep -q "^Allow 10.${GRUPO}.2.0/24" /etc/tinyproxy/tinyproxy.conf || echo "Allow 10.${GRUPO}.2.0/24" >> /etc/tinyproxy/tinyproxy.conf
sed -i "s/^#\?Listen .*/Listen 10.${GRUPO}.1.10/" /etc/tinyproxy/tinyproxy.conf
systemctl restart tinyproxy

# --- Código: solo public/ queda bajo DocumentRoot; includes/ fuera del webroot ---
rm -rf /tmp/inka-src && git clone --depth 1 "$REPO_URL" /tmp/inka-src
install -d -o root -g root /var/www/inka
rm -rf /var/www/inka/public /var/www/inka/includes
cp -r /tmp/inka-src/inka-web/public /tmp/inka-src/inka-web/includes /var/www/inka/
chown -R root:www-data /var/www/inka && find /var/www/inka -type d -exec chmod 750 {} \; && find /var/www/inka -type f -exec chmod 640 {} \;
rm -rf /var/www/html/*   # elimina página por defecto y cualquier resto (backup/, .bak)

# --- Secretos fuera del webroot ---
install -d -m 750 -o root -g www-data /etc/inka
if [[ ! -f /etc/inka/inka.ini ]]; then
  install -m 640 -o root -g www-data /tmp/inka-src/inka-web/inka.ini.example /etc/inka/inka.ini
  echo ">> EDITE /etc/inka/inka.ini (DB_PASS, ADMIN_*). Genere admin con: php /tmp/inka-src/scripts/gen-admin-secret.php"
fi

# --- PHP endurecido ---
PHPINI=$(php -r 'echo php_ini_loaded_file();' | sed 's#/cli/#/apache2/#')
sed -i 's/^expose_php.*/expose_php = Off/; s/^display_errors.*/display_errors = Off/; s/^;\?session.cookie_httponly.*/session.cookie_httponly = 1/' "$PHPINI"

# --- TLS ---
install -d -m 750 /etc/ssl/inka
if [[ -n "$DOMAIN" ]]; then
  DEBIAN_FRONTEND=noninteractive apt-get install -y certbot python3-certbot-apache
  certbot certonly --apache -d "$DOMAIN" --non-interactive --agree-tos -m "admin@${DOMAIN}" --register-unsafely-without-email || true
  ln -sf "/etc/letsencrypt/live/${DOMAIN}/fullchain.pem" /etc/ssl/inka/inka.crt
  ln -sf "/etc/letsencrypt/live/${DOMAIN}/privkey.pem" /etc/ssl/inka/inka.key
else
  PUBIP=$(TOKEN=$(curl -sX PUT http://169.254.169.254/latest/api/token -H 'X-aws-ec2-metadata-token-ttl-seconds: 60'); \
          curl -s -H "X-aws-ec2-metadata-token: $TOKEN" http://169.254.169.254/latest/meta-data/public-ipv4)
  openssl req -x509 -nodes -newkey rsa:3072 -days 365 -subj "/C=CL/O=Empresa INKA/CN=${PUBIP}" \
    -addext "subjectAltName=IP:${PUBIP}" -keyout /etc/ssl/inka/inka.key -out /etc/ssl/inka/inka.crt
fi
chmod 600 /etc/ssl/inka/inka.key 2>/dev/null || true

cp /tmp/inka-src/infra/apache/inka-ssl.conf /etc/apache2/sites-available/inka-ssl.conf
a2enmod ssl headers rewrite >/dev/null
a2dissite 000-default >/dev/null || true
a2ensite inka-ssl >/dev/null
apache2ctl configtest && systemctl reload apache2

# --- Log de auditoría de la aplicación (syslog local4) ---
install -d -m 750 -o syslog -g adm /var/log/inka
echo 'local4.*  /var/log/inka/audit.log' > /etc/rsyslog.d/30-inka.conf
systemctl restart rsyslog

# --- SSH: solo llave, sin root ---
sed -i 's/^#\?PasswordAuthentication.*/PasswordAuthentication no/; s/^#\?PermitRootLogin.*/PermitRootLogin no/' /etc/ssh/sshd_config
systemctl reload ssh
systemctl enable --now fail2ban unattended-upgrades

echo "Web lista. Pruebe: curl -kI https://localhost/"
