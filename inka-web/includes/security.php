<?php
/**
 * Empresa INKA - Controles de seguridad transversales
 *  - Sesión endurecida (cookies Secure/HttpOnly/SameSite)          H-GN-14
 *  - Cabeceras de seguridad (CSP, XFO, nosniff, Referrer-Policy)   H-GN-14
 *  - Tokens CSRF                                                   H-GN-13
 *  - Registro de auditoría (syslog local4 -> /var/log/inka)        H-GN-16
 *  - Autenticación de administrador con contraseña + TOTP (MFA)    H-GN-10 / H-GN-11
 */

require_once __DIR__ . '/config.php';
require_once __DIR__ . '/totp.php';

const INKA_SESSION_IDLE = 900;      // 15 minutos de inactividad
const INKA_MAX_LOGIN_FAILS = 5;     // bloqueo temporal tras 5 intentos
const INKA_LOCKOUT_SECONDS = 300;

function inka_bootstrap(): void {
    $https = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off')
        || (($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '') === 'https');

    session_name('INKASESSID');
    session_set_cookie_params([
        'lifetime' => 0,
        'path'     => '/',
        'secure'   => $https,
        'httponly' => true,
        'samesite' => 'Strict',
    ]);
    ini_set('session.use_strict_mode', '1');
    ini_set('session.use_only_cookies', '1');
    session_start();

    if (isset($_SESSION['last_seen']) && time() - $_SESSION['last_seen'] > INKA_SESSION_IDLE) {
        if (!empty($_SESSION['admin'])) {
            inka_audit('admin_session_timeout', ['user' => $_SESSION['admin']]);
        }
        $_SESSION = [];
        session_regenerate_id(true);
    }
    $_SESSION['last_seen'] = time();

    header("Content-Security-Policy: default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'");
    header('X-Frame-Options: DENY');
    header('X-Content-Type-Options: nosniff');
    header('Referrer-Policy: no-referrer');
    header('Permissions-Policy: geolocation=(), camera=(), microphone=()');
    header_remove('X-Powered-By');
}

function e($v): string {
    return htmlspecialchars((string) $v, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

/* ---------------- CSRF ---------------- */
function csrf_token(): string {
    if (empty($_SESSION['csrf'])) {
        $_SESSION['csrf'] = bin2hex(random_bytes(32));
    }
    return $_SESSION['csrf'];
}

function csrf_field(): string {
    return '<input type="hidden" name="csrf" value="' . e(csrf_token()) . '">';
}

function csrf_check(): void {
    $sent = $_POST['csrf'] ?? '';
    if (!is_string($sent) || empty($_SESSION['csrf']) || !hash_equals($_SESSION['csrf'], $sent)) {
        inka_audit('csrf_rejected', ['uri' => $_SERVER['REQUEST_URI'] ?? '']);
        http_response_code(403);
        exit('Solicitud rechazada (token CSRF inválido).');
    }
}

/* ---------------- Auditoría ---------------- */
function inka_audit(string $event, array $ctx = []): void {
    $ctx['ip'] = $_SERVER['REMOTE_ADDR'] ?? '-';
    $ctx['ua'] = substr($_SERVER['HTTP_USER_AGENT'] ?? '-', 0, 120);
    openlog('inka-web', LOG_PID, LOG_LOCAL4);
    syslog(LOG_NOTICE, $event . ' ' . json_encode($ctx, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES));
    closelog();
}

/* ---------------- Autenticación administrador ---------------- */
function admin_logged_in(): bool {
    return !empty($_SESSION['admin']) && !empty($_SESSION['mfa_ok']);
}

function require_admin(): void {
    if (!admin_logged_in()) {
        header('Location: login.php');
        exit;
    }
}

function admin_locked(): bool {
    return ($_SESSION['lock_until'] ?? 0) > time();
}

/**
 * Verifica usuario + contraseña (hash bcrypt/argon2) + código TOTP de 6 dígitos.
 */
function admin_login(string $user, string $pass, string $otp): bool {
    $c = inka_config();
    if (admin_locked() || empty($c['ADMIN_USER']) || empty($c['ADMIN_PASS_HASH'])) {
        return false;
    }
    $okUser = hash_equals((string) $c['ADMIN_USER'], $user);
    $okPass = password_verify($pass, (string) $c['ADMIN_PASS_HASH']);
    $okOtp  = $c['ADMIN_TOTP_SECRET'] !== '' && totp_verify((string) $c['ADMIN_TOTP_SECRET'], $otp);

    if ($okUser && $okPass && $okOtp) {
        session_regenerate_id(true);
        $_SESSION['admin'] = $user;
        $_SESSION['mfa_ok'] = true;
        $_SESSION['fails'] = 0;
        inka_audit('admin_login_ok', ['user' => $user]);
        return true;
    }
    $_SESSION['fails'] = ($_SESSION['fails'] ?? 0) + 1;
    if ($_SESSION['fails'] >= INKA_MAX_LOGIN_FAILS) {
        $_SESSION['lock_until'] = time() + INKA_LOCKOUT_SECONDS;
        $_SESSION['fails'] = 0;
        inka_audit('admin_login_locked', ['user' => $user]);
    }
    inka_audit('admin_login_fail', ['user' => $user, 'pass_ok' => $okPass, 'otp_ok' => $okOtp]);
    usleep(400000);
    return false;
}

/* ---------------- Utilidades de datos personales (Ley 21.719) ---------------- */
function mask_rut(string $rut): string {
    $clean = preg_replace('/[^0-9kK]/', '', $rut);
    if (strlen($clean) < 4) {
        return '****';
    }
    return str_repeat('•', strlen($clean) - 4) . substr($clean, -4, 3) . '-' . substr($clean, -1);
}

function mask_phone(string $tel): string {
    $digits = preg_replace('/\D/', '', $tel);
    return strlen($digits) > 4 ? '+•• ••••' . substr($digits, -4) : '****';
}

function rut_valido(string $rut): bool {
    $rut = strtoupper(preg_replace('/[^0-9kK]/', '', $rut));
    if (!preg_match('/^\d{7,8}[0-9K]$/', $rut)) {
        return false;
    }
    $cuerpo = substr($rut, 0, -1);
    $dv = substr($rut, -1);
    $suma = 0;
    $mult = 2;
    for ($i = strlen($cuerpo) - 1; $i >= 0; $i--) {
        $suma += (int) $cuerpo[$i] * $mult;
        $mult = $mult === 7 ? 2 : $mult + 1;
    }
    $res = 11 - ($suma % 11);
    $esperado = $res === 11 ? '0' : ($res === 10 ? 'K' : (string) $res);
    return $dv === $esperado;
}
