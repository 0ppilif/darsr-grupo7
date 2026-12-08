# darsr-grupoN · Migración segura de Empresa INKA a AWS

Sistema de **Gobernanza Activa y Cumplimiento (Compliance-as-Code)** para la Evaluación Práctica U3 de
*Diseño de Arquitectura de Redes Seguras* (INACAP La Serena, docente Marcos Rodríguez Cerda).

- **Sistema publicado:** https://darsr-grupoN.pages.dev
- **Datos y evidencias:** [`data/proyecto-grupo7.json`](data/proyecto-grupo7.json)
- **Script de auditoría:** [`scripts/audit_inka.py`](scripts/audit_inka.py)

> Reemplace `N` por el número de grupo en el nombre del repositorio, en el archivo de datos y en
> la pestaña **Documento → Datos del proyecto**. Todo el direccionamiento (10.N.0.0/16), los códigos
> `H-GN-XX` y los nombres de recursos se recalculan automáticamente.

## Estructura

| Ruta | Contenido |
|---|---|
| `index.html`, `assets/`, `vendor/` | Aplicación web estática (sin backend). Persistencia en `localStorage`, exportación/importación JSON y PDF con jsPDF (MIT, vendorizado). |
| `data/proyecto-grupo7.json` | Alcance, inventario (22 activos), 22 hallazgos `H-GN-XX`, matriz de responsabilidad compartida, SoA con los 93 controles ISO/IEC 27001:2022, plan de migración, resultados de verificación y políticas. |
| `scripts/audit_inka.py` | Auditoría automatizada: AWS CLI (IAM/MFA, Budgets, VPC, SG, EBS, CloudTrail, IMDSv2), pruebas activas (Nmap, TLS, cabeceras, rutas sensibles, 3306) y privilegios de MariaDB. Genera el JSON que ingiere el módulo *Verificación*. |
| `inka-web/` | Plataforma web **remediada**: `public/` (DocumentRoot) e `includes/` (fuera del webroot). |
| `database/` | `inka_db.sql` (original del docente) + `hardening.sql.template` (mínimo privilegio). |
| `infra/` | Scripts AWS CLI de despliegue (00 a 05), aprovisionamiento de instancias y VirtualHost Apache con TLS. |
| `legacy/` | Código y SQL originales sin modificar, como **evidencia reproducible** de los hallazgos. |

## Módulos del sistema

Panel de resumen (cálculos automáticos) · Alcance del SGSI · Inventario · Auditoría técnica de brechas ·
Matriz de Responsabilidad Compartida · Declaración de Aplicabilidad · Migración (etapas, arquitectura, evidencias y capturas) ·
Verificación automatizada (CUMPLE / NO CUMPLE) · Política (general + on premise + on cloud) · Documento PDF.

Regla de verificación: un control con pruebas automatizadas es **CUMPLE** si todas sus pruebas están en PASS y
**NO CUMPLE** si alguna falla o no hay resultados cargados. Los controles organizacionales sin prueba técnica se
verifican manualmente (estado *Verificado* + evidencia registrada).

## Procedimiento de migración

```bash
export GRUPO=7 AWS_REGION=us-east-1 BUDGET_EMAIL=correo@inacapmail.cl
# 0) Consola: activar MFA en root y crear un usuario IAM por integrante (con MFA)
bash infra/00-asegurar-cuenta.sh      # políticas IAM mín. privilegio + DenyAllWithoutMFA, contraseñas, Budgets, EBS cifrado por defecto
bash infra/01-red.sh                  # VPC 10.N.0.0/16, subred pública 10.N.1.0/24, privada 10.N.2.0/24, IGW, rutas
bash infra/02-security-groups.sh      # sg-web (80/443, 22 /32) y sg-db (3306 solo desde sg-web)
bash infra/03-instancias.sh           # EC2 web (IP pública) y BD (sin IP pública), EBS cifrado, IMDSv2
bash infra/04-cloudtrail.sh           # CloudTrail multirregión + bucket S3 privado cifrado

source infra/.state-g$GRUPO
# Web
scp -i $KEY_NAME.pem infra/provision-web.sh ubuntu@$WEB_IP:
ssh -i $KEY_NAME.pem ubuntu@$WEB_IP "sudo GRUPO=$GRUPO bash provision-web.sh"     # opcional: dominio DuckDNS como argumento
# BD (vía bastión; instala MariaDB usando la web como proxy, sin NAT Gateway)
scp -i $KEY_NAME.pem -o ProxyJump=ubuntu@$WEB_IP database/inka_db.sql database/hardening.sql.template infra/provision-db.sh ubuntu@10.$GRUPO.2.10:
ssh -i $KEY_NAME.pem -J ubuntu@$WEB_IP ubuntu@10.$GRUPO.2.10 "sudo GRUPO=$GRUPO bash provision-db.sh"
# Copiar DB_PASS en /etc/inka/inka.ini de la web y generar el admin del panel:
ssh -i $KEY_NAME.pem ubuntu@$WEB_IP "php /tmp/inka-src/scripts/gen-admin-secret.php && sudo nano /etc/inka/inka.ini"
bash infra/05-cerrar-bastion.sh       # retira el proxy temporal (agregar --sin-ssh para dejar solo 3306)
ssh -i $KEY_NAME.pem ubuntu@$WEB_IP "sudo systemctl disable --now tinyproxy"
```

## MFA documentado (instrucción docente 01-12-2026)

El entorno AWS de la actividad no permite activar MFA en la cuenta root ni en los usuarios IAM. Por instrucción del
docente, el requisito se cumple **documentando el procedimiento de activación**. El procedimiento completo (requisitos,
pasos para root, pasos para usuarios IAM con la política `DenyAllWithoutMFA` y comandos de verificación) está en
`data/proyecto-grupo7.json` → `mfa`. Se edita en **Alcance → Procedimiento de activación de MFA** y se imprime en la
sección 2 del PDF.

Mientras la casilla *Procedimiento documentado* esté marcada, el módulo **Verificación** registra las pruebas `AWS-01` y
`AWS-02` como **DOCUMENTADO** (se muestra igual el resultado real). Cuentan como cumplidas para los controles 8.5 y 5.17,
pero solo si el control tiene además alguna otra prueba real cargada. La documentación nunca reemplaza al resto de las
pruebas.

### Despliegue realizado en AWS Academy Learner Lab (grupo 7, 08-12-2026)

Desde AWS CloudShell (cuenta del lab, `us-east-1`) se ejecutaron `01-red.sh`, `02-security-groups.sh`, `03-instancias.sh`,
`04-cloudtrail.sh` y `06-desplegar.sh`. Este último aprovisiona la web y la BD, genera los secretos y cierra el bastión sin
pasos interactivos. Los secretos (clave de `inka_app` y del administrador del panel con TOTP) quedan solo en
`~/inka-secretos-g7.txt` de CloudShell, y la llave en `~/desarrollo-ti-/inka-g7-key.pem`. Ninguno de los dos se sube a Git.
`00-asegurar-cuenta.sh` no se usa en el lab: el MFA quedó documentado (ver abajo) y Budgets y el cifrado EBS por defecto se
configuraron directamente.

## Verificación (Compliance-as-Code) y defensa en vivo

```bash
python3 scripts/audit_inka.py todo --grupo $GRUPO --target $WEB_IP -o resultados-aws-ext.json
scp -i $KEY_NAME.pem scripts/audit_inka.py ubuntu@$WEB_IP: && \
ssh -i $KEY_NAME.pem ubuntu@$WEB_IP "sudo python3 audit_inka.py db --grupo $GRUPO -o r.json && cat r.json" > resultados-db.json
```

Cargue ambos JSON en **Verificación**, remedie todo control NO CUMPLE, vuelva a ejecutar y pulse
*Marcar CUMPLE como Verificado en SoA*. Luego **Exportar JSON** → reemplazar `data/proyecto-grupo7.json` → commit.

Pruebas típicas de la defensa: `nc -vz $WEB_IP 3306` (debe fallar), `nmap -Pn -p 22,80,443,3306 $WEB_IP`,
`curl -skI https://$WEB_IP/`, `curl -sk -o /dev/null -w "%{http_code}" https://$WEB_IP/backup/config.php.bak`,
`aws cloudtrail lookup-events --max-results 5`.

## Publicación en Cloudflare Pages

Cloudflare → Workers & Pages → Create → Pages → conectar este repositorio. Nombre del proyecto: `darsr-grupoN`.

- **Build command:** `mkdir -p dist && cp -r index.html assets vendor data _headers dist/`
- **Build output directory:** `dist`

Así solo se publica el sistema y sus datos (no el código PHP, infra ni legacy).

## Remediaciones principales en la plataforma web

Secretos fuera del código y del webroot (`/etc/inka/inka.ini` 0640) · `includes/` fuera del DocumentRoot ·
eliminación de `backup/` y bloqueo de `.bak/.sql/.ini/.git` · panel admin con contraseña bcrypt + **TOTP (MFA)**,
bloqueo por intentos y expiración de sesión · enmascaramiento de datos personales · CSRF en todos los formularios ·
cabeceras CSP/XFO/nosniff/HSTS y cookie Secure/HttpOnly/SameSite · errores genéricos · validación de RUT, correo y stock ·
log de auditoría (syslog local4) · usuario de BD con SELECT/INSERT/UPDATE(stock) solo sobre `inka_gN` desde `10.N.1.0/24`.

## Licencias de terceros

jsPDF y jspdf-autotable (MIT). Ubuntu, Apache, PHP y MariaDB (licencias libres respectivas).
