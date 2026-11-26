#!/usr/bin/env python3
"""
audit_inka.py - Auditoría técnica automatizada (Compliance-as-Code) - Empresa INKA / DARSR

Contrasta el estado REAL de la infraestructura contra los controles comprometidos en la SoA
(ISO/IEC 27001:2022) y genera un JSON que se carga en el módulo "Verificación" del sistema.

Modos:
  aws      Revisa la cuenta/VPC/EC2/SG/EBS/CloudTrail/Budgets con AWS CLI (perfil/credenciales actuales)
  externo  Pruebas activas desde la estación de auditoría contra la IP/dominio público de la web
           (nmap, TLS, cabeceras, rutas sensibles, acceso directo a 3306)
  db       Ejecutar EN la instancia web: revisa privilegios del usuario de aplicación en MariaDB
  todo     aws + externo

Ejemplos:
  python3 scripts/audit_inka.py aws     --grupo 7 -o resultados-aws.json
  python3 scripts/audit_inka.py externo --grupo 7 --target 54.12.34.56 -o resultados-ext.json
  python3 scripts/audit_inka.py todo    --grupo 7 --target 54.12.34.56 -o data/resultados-g7.json
  sudo python3 audit_inka.py db --grupo 7 -o resultados-db.json      (en la instancia web)

Requisitos: Python 3.8+, AWS CLI v2 configurado (modo aws), nmap y curl (modo externo).
Código de salida: 0 si todo CUMPLE, 2 si existe al menos un NO CUMPLE.
"""
import argparse
import os
import re
import warnings
import datetime as dt
import json
import shutil
import socket
import ssl
import subprocess
import sys

RESULTS = []
warnings.filterwarnings("ignore", category=DeprecationWarning)


def add(cid, nombre, controles, hallazgos, ok, evidencia, grupo):
    RESULTS.append({
        "id": cid,
        "nombre": nombre,
        "controles": controles,
        "hallazgos": [h.replace("GN", f"G{grupo}") for h in hallazgos],
        "resultado": "PASS" if ok else "FAIL",
        "evidencia": evidencia if isinstance(evidencia, str) else json.dumps(evidencia, ensure_ascii=False),
    })
    mark = "\033[32mCUMPLE   \033[0m" if ok else "\033[31mNO CUMPLE\033[0m"
    print(f"  [{mark}] {cid:7} {nombre}", file=sys.stderr)


def aws(*args, region=None):
    cmd = ["aws", *args, "--output", "json"]
    if region:
        cmd += ["--region", region]
    p = subprocess.run(cmd, capture_output=True, text=True)
    if p.returncode != 0:
        raise RuntimeError(p.stderr.strip() or f"error en {' '.join(cmd)}")
    return json.loads(p.stdout) if p.stdout.strip() else {}


def safe(fn, cid, nombre, controles, hallazgos, grupo):
    try:
        fn()
    except Exception as exc:  # cualquier error de consulta cuenta como NO CUMPLE con evidencia
        add(cid, nombre, controles, hallazgos, False, f"Error al verificar: {exc}", grupo)


# ----------------------------------------------------------------------------- AWS
def modo_aws(g, region):
    print(f"== Verificación AWS (grupo {g}, región {region})", file=sys.stderr)
    cidr = f"10.{g}.0.0/16"
    ctx = {}

    def c_root_mfa():
        s = aws("iam", "get-account-summary")["SummaryMap"]
        add("AWS-01", "MFA habilitado en la cuenta root", ["8.5", "5.17"], ["H-GN-11"],
            s.get("AccountMFAEnabled") == 1, {"AccountMFAEnabled": s.get("AccountMFAEnabled")}, g)
    safe(c_root_mfa, "AWS-01", "MFA habilitado en la cuenta root", ["8.5", "5.17"], ["H-GN-11"], g)

    def c_users_mfa():
        users = aws("iam", "list-users")["Users"]
        sin = []
        for u in users:
            name = u["UserName"]
            has_console = True
            try:
                aws("iam", "get-login-profile", "--user-name", name)
            except RuntimeError:
                has_console = False
            mfa = aws("iam", "list-mfa-devices", "--user-name", name)["MFADevices"]
            if not mfa and has_console:
                sin.append(name)
        add("AWS-02", "Usuarios IAM con consola tienen MFA", ["8.5", "5.17"], ["H-GN-11"], not sin,
            {"usuarios": [u["UserName"] for u in users], "sin_mfa": sin}, g)
    safe(c_users_mfa, "AWS-02", "Usuarios IAM con consola tienen MFA", ["8.5", "5.17"], ["H-GN-11"], g)

    def c_least_priv():
        users = aws("iam", "list-users")["Users"]
        admins, keys_root = [], None
        for u in users:
            pol = aws("iam", "list-attached-user-policies", "--user-name", u["UserName"])["AttachedPolicies"]
            if any(p["PolicyName"] == "AdministratorAccess" for p in pol):
                admins.append(u["UserName"])
        keys_root = aws("iam", "get-account-summary")["SummaryMap"].get("AccountAccessKeysPresent")
        add("AWS-03", "Mínimo privilegio IAM (sin AdministratorAccess directo, root sin access keys)",
            ["8.2", "5.15", "5.18"], ["H-GN-07"], not admins and keys_root == 0,
            {"usuarios_con_AdministratorAccess": admins, "root_access_keys": keys_root}, g)
    safe(c_least_priv, "AWS-03", "Mínimo privilegio IAM", ["8.2", "5.15", "5.18"], ["H-GN-07"], g)

    def c_budget():
        acct = aws("sts", "get-caller-identity")["Account"]
        b = aws("budgets", "describe-budgets", "--account-id", acct).get("Budgets", [])
        add("AWS-04", "Alerta de presupuesto AWS Budgets configurada", ["8.6", "5.23"], [], bool(b),
            {"budgets": [x["BudgetName"] + " " + x["BudgetLimit"]["Amount"] + x["BudgetLimit"]["Unit"] for x in b]}, g)
    safe(c_budget, "AWS-04", "Alerta de presupuesto AWS Budgets", ["8.6", "5.23"], [], g)

    def c_vpc():
        v = aws("ec2", "describe-vpcs", "--filters", f"Name=cidr,Values={cidr}", region=region)["Vpcs"]
        ctx["vpc"] = v[0]["VpcId"] if v else None
        add("AWS-05", f"VPC {cidr} creada", ["8.22", "8.27"], ["H-GN-01"], bool(v),
            {"vpc": ctx["vpc"], "cidr": cidr}, g)
    safe(c_vpc, "AWS-05", f"VPC {cidr} creada", ["8.22", "8.27"], ["H-GN-01"], g)

    def c_subnets():
        vpc = ctx.get("vpc")
        subs = aws("ec2", "describe-subnets", "--filters", f"Name=vpc-id,Values={vpc}", region=region)["Subnets"]
        by = {s["CidrBlock"]: s for s in subs}
        pub, priv = by.get(f"10.{g}.1.0/24"), by.get(f"10.{g}.2.0/24")
        rts = aws("ec2", "describe-route-tables", "--filters", f"Name=vpc-id,Values={vpc}", region=region)["RouteTables"]

        def rt_for(sid):
            for rt in rts:
                if any(a.get("SubnetId") == sid for a in rt.get("Associations", [])):
                    return rt
            return next((rt for rt in rts if any(a.get("Main") for a in rt.get("Associations", []))), None)

        def has_igw(rt):
            return rt and any(r.get("GatewayId", "").startswith("igw-") and r.get("DestinationCidrBlock") == "0.0.0.0/0"
                              for r in rt["Routes"])
        ok = bool(pub and priv) and has_igw(rt_for(pub["SubnetId"])) and not has_igw(rt_for(priv["SubnetId"]))
        ctx["priv"] = priv["SubnetId"] if priv else None
        ctx["pub"] = pub["SubnetId"] if pub else None
        add("AWS-06", "Subred pública 10.N.1.0/24 con IGW y privada 10.N.2.0/24 sin ruta a Internet",
            ["8.22", "8.20"], ["H-GN-01", "H-GN-02"], ok,
            {"publica": ctx["pub"], "privada": ctx["priv"],
             "privada_ruta_igw": bool(priv) and has_igw(rt_for(priv["SubnetId"]))}, g)
    safe(c_subnets, "AWS-06", "Segmentación de subredes", ["8.22", "8.20"], ["H-GN-01", "H-GN-02"], g)

    def load_instances():
        vpc = ctx.get("vpc")
        res = aws("ec2", "describe-instances", "--filters", f"Name=vpc-id,Values={vpc}",
                  "Name=instance-state-name,Values=running,stopped", region=region)
        inst = [i for r in res["Reservations"] for i in r["Instances"]]
        ctx["inst"] = inst
        ctx["db"] = [i for i in inst if i["SubnetId"] == ctx.get("priv")]
        ctx["web"] = [i for i in inst if i["SubnetId"] == ctx.get("pub")]
    try:
        load_instances()
    except Exception as exc:
        ctx["inst"], ctx["db"], ctx["web"] = [], [], []
        print(f"  ! no se pudieron leer instancias: {exc}", file=sys.stderr)

    def c_db_nopub():
        db = ctx["db"]
        ok = bool(db) and all(not i.get("PublicIpAddress") for i in db)
        add("AWS-07", "Instancia de BD en subred privada sin IP pública", ["8.20", "8.22"], ["H-GN-01", "H-GN-02"], ok,
            [{"id": i["InstanceId"], "ip_privada": i.get("PrivateIpAddress"), "ip_publica": i.get("PublicIpAddress")} for i in db], g)
    safe(c_db_nopub, "AWS-07", "BD sin IP pública", ["8.20", "8.22"], ["H-GN-01", "H-GN-02"], g)

    def sg_of(insts):
        ids = sorted({sg["GroupId"] for i in insts for sg in i["SecurityGroups"]})
        return aws("ec2", "describe-security-groups", "--group-ids", *ids, region=region)["SecurityGroups"] if ids else []

    def c_sg_web():
        sgs = sg_of(ctx["web"])
        problemas, vistos = [], set()
        for sg in sgs:
            for p in sg["IpPermissions"]:
                port = p.get("FromPort")
                for r in p.get("IpRanges", []):
                    vistos.add(port)
                    if r["CidrIp"] == "0.0.0.0/0" and port not in (80, 443):
                        problemas.append(f"{sg['GroupId']}:{port} abierto a 0.0.0.0/0")
                    if port == 22 and not r["CidrIp"].endswith("/32"):
                        problemas.append(f"{sg['GroupId']}:22 desde {r['CidrIp']} (no /32)")
                if p.get("IpProtocol") == "-1":
                    problemas.append(f"{sg['GroupId']}: regla 'todo el tráfico'")
                if port == 8888:
                    problemas.append(f"{sg['GroupId']}:8888 proxy temporal aún abierto")
        ok = bool(sgs) and not problemas and 443 in vistos
        add("AWS-08", "SG web: 80/443 desde Internet y 22 solo desde IP de administración (/32)",
            ["8.20", "8.21"], ["H-GN-03"], ok,
            {"sg": [s["GroupId"] for s in sgs], "problemas": problemas}, g)
    safe(c_sg_web, "AWS-08", "SG web mínimo privilegio", ["8.20", "8.21"], ["H-GN-03"], g)

    def c_sg_db():
        sgs = sg_of(ctx["db"])
        web_sgs = {sg["GroupId"] for i in ctx["web"] for sg in i["SecurityGroups"]}
        problemas, m3306 = [], False
        for sg in sgs:
            for p in sg["IpPermissions"]:
                port = p.get("FromPort")
                if p.get("IpRanges") or p.get("Ipv6Ranges") or p.get("IpProtocol") == "-1":
                    problemas.append(f"{sg['GroupId']}:{port} con origen CIDR (debe ser solo SG web)")
                for pair in p.get("UserIdGroupPairs", []):
                    if pair["GroupId"] not in web_sgs:
                        problemas.append(f"{sg['GroupId']}:{port} desde SG ajeno {pair['GroupId']}")
                    elif port == 3306:
                        m3306 = True
                    elif port != 22:
                        problemas.append(f"{sg['GroupId']}:{port} puerto no requerido")
        ok = bool(sgs) and m3306 and not problemas
        add("AWS-09", "SG BD: 3306 exclusivamente desde el SG web", ["8.20", "8.22"], ["H-GN-02", "H-GN-08"], ok,
            {"sg": [s["GroupId"] for s in sgs], "3306_desde_sg_web": m3306, "problemas": problemas}, g)
    safe(c_sg_db, "AWS-09", "SG BD mínimo privilegio", ["8.20", "8.22"], ["H-GN-02", "H-GN-08"], g)

    def c_ebs():
        ids = [i["InstanceId"] for i in ctx["inst"]]
        vols = aws("ec2", "describe-volumes", "--filters", f"Name=attachment.instance-id,Values={','.join(ids)}",
                   region=region)["Volumes"] if ids else []
        noenc = [v["VolumeId"] for v in vols if not v["Encrypted"]]
        default = aws("ec2", "get-ebs-encryption-by-default", region=region).get("EbsEncryptionByDefault")
        add("AWS-10", "Volúmenes EBS cifrados (cifrado en reposo)", ["8.24", "5.34"], ["H-GN-15"],
            bool(vols) and not noenc,
            {"volumenes": [{"id": v["VolumeId"], "cifrado": v["Encrypted"]} for v in vols],
             "cifrado_por_defecto": default}, g)
    safe(c_ebs, "AWS-10", "EBS cifrado", ["8.24", "5.34"], ["H-GN-15"], g)

    def c_trail():
        trails = aws("cloudtrail", "describe-trails", region=region)["trailList"]
        estado = []
        ok = False
        for t in trails:
            st = aws("cloudtrail", "get-trail-status", "--name", t["TrailARN"], region=region)
            estado.append({"trail": t["Name"], "multi_region": t.get("IsMultiRegionTrail"),
                           "validacion": t.get("LogFileValidationEnabled"), "logging": st.get("IsLogging")})
            if st.get("IsLogging") and t.get("IsMultiRegionTrail"):
                ok = True
        add("AWS-11", "CloudTrail activo y multirregión (trazabilidad administrativa)", ["8.15", "8.16", "5.28"],
            ["H-GN-16"], ok, estado, g)
    safe(c_trail, "AWS-11", "CloudTrail activo", ["8.15", "8.16", "5.28"], ["H-GN-16"], g)

    def c_imds():
        bad = [i["InstanceId"] for i in ctx["inst"] if i.get("MetadataOptions", {}).get("HttpTokens") != "required"]
        add("AWS-12", "IMDSv2 obligatorio en instancias EC2", ["8.9"], ["H-GN-20"], bool(ctx["inst"]) and not bad,
            {"sin_imdsv2": bad}, g)
    safe(c_imds, "AWS-12", "IMDSv2 obligatorio", ["8.9"], ["H-GN-20"], g)


# ----------------------------------------------------------------------------- EXTERNO
def curl(args):
    p = subprocess.run(["curl", "-s", "-k", "-m", "10", *args], capture_output=True, text=True)
    return p.stdout


def http_status(url):
    out = curl(["-o", "/dev/null", "-w", "%{http_code} %{redirect_url}", url]).split(" ", 1)
    return out[0], (out[1] if len(out) > 1 else "")


def tcp_open(host, port, timeout=4):
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def modo_externo(g, target, db_ip):
    print(f"== Pruebas activas externas contra {target}", file=sys.stderr)
    base = f"https://{target}"

    # nmap
    if shutil.which("nmap"):
        p = subprocess.run(["nmap", "-Pn", "-sT", "-p", "21,22,23,80,443,445,3306,8080,8888", "--open", target],
                           capture_output=True, text=True)
        abiertos = sorted({int(line.split("/")[0]) for line in p.stdout.splitlines() if "/tcp" in line and "open" in line})
        extra = [x for x in abiertos if x not in (22, 80, 443)]
        add("EXT-01", "Nmap: solo 22/80/443 expuestos en la web (sin 3306/445/8888)", ["8.20", "8.21"],
            ["H-GN-02", "H-GN-03"], not extra, {"puertos_abiertos": abiertos, "nmap": p.stdout[-600:]}, g)
    else:
        abiertos = [pt for pt in (21, 22, 23, 80, 443, 445, 3306, 8080, 8888) if tcp_open(target, pt, 3)]
        extra = [x for x in abiertos if x not in (22, 80, 443)]
        add("EXT-01", "Escaneo TCP: solo 22/80/443 expuestos (nmap no instalado, connect-scan)", ["8.20", "8.21"],
            ["H-GN-02", "H-GN-03"], not extra, {"puertos_abiertos": abiertos}, g)

    # 3306 directo
    hosts = [target] + ([db_ip] if db_ip else [])
    res3306 = {h: tcp_open(h, 3306) for h in hosts}
    add("EXT-02", "Acceso directo al puerto 3306 desde Internet denegado", ["8.20", "8.22"],
        ["H-GN-02", "H-GN-08"], not any(res3306.values()), {"3306_abierto": res3306}, g)

    # HTTP -> HTTPS
    code, loc = http_status(f"http://{target}/")
    add("EXT-03", "HTTP redirige a HTTPS (301/308)", ["8.24", "5.14"], ["H-GN-04"],
        code in ("301", "308") and loc.startswith("https://"), {"http_code": code, "location": loc}, g)

    # TLS
    try:
        ctxs = ssl.create_default_context()
        ctxs.check_hostname = False
        ctxs.verify_mode = ssl.CERT_NONE
        with socket.create_connection((target, 443), timeout=6) as s:
            with ctxs.wrap_socket(s, server_hostname=target) as ss:
                ver, cipher = ss.version(), ss.cipher()[0]
        tls_ok = ver in ("TLSv1.2", "TLSv1.3")
        old = False
        try:
            c_old = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            c_old.check_hostname = False
            c_old.verify_mode = ssl.CERT_NONE
            c_old.maximum_version = ssl.TLSVersion.TLSv1_1
            c_old.minimum_version = ssl.TLSVersion.TLSv1
            with socket.create_connection((target, 443), timeout=6) as s:
                with c_old.wrap_socket(s, server_hostname=target):
                    old = True
        except Exception:
            old = False
        add("EXT-04", "HTTPS operativo con TLS 1.2/1.3 y sin TLS 1.0/1.1", ["8.24", "5.14"], ["H-GN-04"],
            tls_ok and not old, {"version": ver, "cifrado": cipher, "acepta_tls_1.0_1.1": old}, g)
    except Exception as exc:
        add("EXT-04", "HTTPS operativo con TLS 1.2/1.3", ["8.24", "5.14"], ["H-GN-04"], False, f"sin TLS: {exc}", g)

    # Cabeceras
    hdr = curl(["-I", base + "/"]).lower()
    req = ["strict-transport-security", "x-frame-options", "x-content-type-options", "content-security-policy"]
    faltan = [h for h in req if h + ":" not in hdr]
    filtra = [l.strip() for l in hdr.splitlines()
              if l.startswith("x-powered-by") or (l.startswith("server:") and any(ch.isdigit() for ch in l))]
    add("EXT-05", "Cabeceras de seguridad presentes (HSTS, XFO, nosniff, CSP)", ["8.26", "8.28"], ["H-GN-14"],
        not faltan, {"faltantes": faltan}, g)
    add("EXT-06", "Sin divulgación de versión (Server/X-Powered-By)", ["8.9"], ["H-GN-20"], not filtra,
        {"cabeceras_reveladoras": filtra}, g)
    cookie = [l for l in hdr.splitlines() if l.startswith("set-cookie")]
    ck_ok = all("secure" in c and "httponly" in c and "samesite" in c for c in cookie)
    add("EXT-07", "Cookie de sesión con Secure, HttpOnly y SameSite", ["8.26", "8.5"], ["H-GN-14"], ck_ok,
        {"set-cookie": cookie}, g)

    # Rutas sensibles
    rutas = ["/backup/config.php.bak", "/backup/", "/config.php", "/includes/config.php", "/.git/config",
             "/inka_db.sql", "/database/inka_db.sql", "/legacy/inka-web/config.php"]
    estados = {r: http_status(base + r)[0] for r in rutas}
    leak = curl([base + "/backup/config.php.bak"])
    expuestas = {r: c for r, c in estados.items() if c == "200"}
    add("EXT-08", "Rutas y archivos sensibles denegados (backup, .bak, config, .git, .sql)", ["8.9", "8.12", "5.17"],
        ["H-GN-05", "H-GN-06"], not expuestas and "DB_PASS" not in leak, {"codigos": estados}, g)

    # admin sin autenticación
    code_adm, loc_adm = http_status(base + "/admin.php")
    body = curl([base + "/admin.php"])
    pii = any(s in body for s in ("@finanzasandinas", "16.842.319", "c.valenzuela"))
    add("EXT-09", "admin.php exige autenticación (sin exposición de datos personales)", ["8.3", "5.15", "5.34", "8.5"],
        ["H-GN-10"], code_adm in ("302", "303", "401", "403") and not pii,
        {"http_code": code_adm, "location": loc_adm, "pii_visible": pii}, g)

    # Funcional extremo a extremo
    cat = curl([base + "/index.php"])
    ok_cat = "INKA" in cat and "Agregar al carrito" in cat
    add("EXT-10", "Catálogo operativo y conectado a la BD (prueba funcional E2E)", ["8.29"], [],
        ok_cat, {"catalogo_con_productos": ok_cat, "bytes": len(cat)}, g)

    # Error genérico
    err = curl([base + "/index.php?q=%27%22%5C"])
    leak_err = any(s in err.lower() for s in ("mysqli", "fatal error", "stack trace", "sql syntax", "warning:"))
    add("EXT-11", "Errores sin divulgación técnica (entrada maliciosa en buscador)", ["8.28", "8.26"], ["H-GN-12"],
        not leak_err, {"divulga_error": leak_err}, g)


# ----------------------------------------------------------------------------- DB (en la web)
def modo_db(g):
    print("== Verificación de privilegios en MariaDB (desde la instancia web)", file=sys.stderr)
    import configparser
    cp = configparser.ConfigParser(inline_comment_prefixes=(";",))
    with open("/etc/inka/inka.ini", encoding="utf-8") as fh:
        cp.read_string("[x]\n" + fh.read())
    c = {k.upper(): v.strip().strip('"') for k, v in cp["x"].items()}
    cmd = ["mysql", "-h", c["DB_HOST"], "-u", c["DB_USER"], "-N", "-e", "SHOW GRANTS"]
    env = dict(os.environ, MYSQL_PWD=c["DB_PASS"])          # la clave no aparece en la lista de procesos
    p = subprocess.run(cmd, capture_output=True, text=True, env=env)
    # nunca incluir el hash de la contraseña en la evidencia
    grants = [re.sub(r"IDENTIFIED BY PASSWORD '[^']*'", "IDENTIFIED BY PASSWORD '***'", l) for l in p.stdout.splitlines() if l.strip()]
    texto = "\n".join(grants)
    bad = ("ALL PRIVILEGES" in texto or "ON *.*" in texto.replace("USAGE ON *.*", "")
           or "GRANT OPTION" in texto or "'%'" in texto)
    ok = p.returncode == 0 and not bad and f"inka_g{g}" in texto and f"10.{g}.1." in texto
    add("DB-01", f"Usuario de aplicación con mínimo privilegio solo sobre inka_g{g} desde 10.{g}.1.0/24",
        ["8.2", "5.15", "5.18", "8.3"], ["H-GN-07", "H-GN-08"], ok, {"grants": grants, "error": p.stderr[-300:]}, g)

    st = os.stat("/etc/inka/inka.ini")
    perm = oct(st.st_mode & 0o777)
    add("DB-02", "Secretos fuera del webroot (/etc/inka/inka.ini, permisos 0640)", ["5.17", "8.4"],
        ["H-GN-05", "H-GN-09"], perm in ("0o640", "0o600") and not os.path.exists("/var/www/inka/public/config.php"),
        {"permisos": perm}, g)
    p2 = subprocess.run(["grep", "-rIl", "Inka2026!\\|cisco", "/var/www/"], capture_output=True, text=True)
    add("DB-03", "Credenciales heredadas (Inka2026!, cisco/cisco) eliminadas del servidor web", ["5.17", "8.5"],
        ["H-GN-09", "H-GN-11"], p2.stdout.strip() == "", {"archivos": p2.stdout.split()}, g)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("modo", choices=["aws", "externo", "db", "todo"])
    ap.add_argument("--grupo", "-g", required=True, type=int)
    ap.add_argument("--region", default=None)
    ap.add_argument("--target", help="IP pública o dominio de la instancia web (modo externo/todo)")
    ap.add_argument("--db-ip", help="IP privada de la BD (para intentar 3306 directo)")
    ap.add_argument("-o", "--output", default=None)
    a = ap.parse_args()

    region = a.region
    if a.modo in ("aws", "todo") and not region:
        p = subprocess.run(["aws", "configure", "get", "region"], capture_output=True, text=True)
        region = p.stdout.strip() or "us-east-1"

    if a.modo in ("aws", "todo"):
        modo_aws(a.grupo, region)
    if a.modo in ("externo", "todo"):
        if not a.target:
            ap.error("--target es obligatorio para el modo externo")
        modo_externo(a.grupo, a.target, a.db_ip)
    if a.modo == "db":
        modo_db(a.grupo)

    ok = sum(r["resultado"] == "PASS" for r in RESULTS)
    out = {
        "tipo": "inka-compliance-results",
        "version": 1,
        "grupo": a.grupo,
        "modo": a.modo,
        "region": region,
        "objetivo": a.target,
        "generado": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "herramienta": "scripts/audit_inka.py",
        "resumen": {"total": len(RESULTS), "pass": ok, "fail": len(RESULTS) - ok},
        "resultados": RESULTS,
    }
    data = json.dumps(out, ensure_ascii=False, indent=2)
    if a.output:
        with open(a.output, "w", encoding="utf-8") as fh:
            fh.write(data)
        print(f"\nResultados: {ok}/{len(RESULTS)} CUMPLE -> {a.output}", file=sys.stderr)
    else:
        print(data)
    sys.exit(0 if ok == len(RESULTS) else 2)


if __name__ == "__main__":
    main()
