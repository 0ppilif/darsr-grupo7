<?php
/**
 * Empresa INKA - Configuración (remediado H-GN-05 / H-GN-06 / H-GN-09)
 *
 * Los secretos YA NO viven en el código ni en el webroot. Se leen desde
 * /etc/inka/inka.ini (propietario root:www-data, permisos 0640), o desde
 * variables de entorno definidas en el VirtualHost (SetEnv) como respaldo.
 * Ver inka-web/inka.ini.example.
 */

const INKA_INI = '/etc/inka/inka.ini';

function inka_config(): array {
    static $cfg = null;
    if ($cfg !== null) {
        return $cfg;
    }
    $ini = is_readable(INKA_INI) ? parse_ini_file(INKA_INI, false, INI_SCANNER_RAW) : [];
    $get = static function (string $k, $default = null) use ($ini) {
        if (isset($ini[$k]) && $ini[$k] !== '') {
            return $ini[$k];
        }
        $env = getenv('INKA_' . $k);
        return ($env !== false && $env !== '') ? $env : $default;
    };
    $cfg = [
        'DB_HOST'         => $get('DB_HOST'),
        'DB_USER'         => $get('DB_USER'),
        'DB_PASS'         => $get('DB_PASS'),
        'DB_NAME'         => $get('DB_NAME'),
        'DB_PORT'         => (int) $get('DB_PORT', 3306),
        'DB_SSL'          => $get('DB_SSL', '0') === '1',
        'DB_SSL_CA'       => $get('DB_SSL_CA', ''),
        'ADMIN_USER'      => $get('ADMIN_USER'),
        'ADMIN_PASS_HASH' => $get('ADMIN_PASS_HASH'),
        'ADMIN_TOTP_SECRET' => $get('ADMIN_TOTP_SECRET', ''),
    ];
    foreach (['DB_HOST', 'DB_USER', 'DB_PASS', 'DB_NAME'] as $k) {
        if (empty($cfg[$k])) {
            error_log("INKA: falta el parámetro de configuración $k");
            http_response_code(500);
            exit('Servicio no disponible.');
        }
    }
    return $cfg;
}

mysqli_report(MYSQLI_REPORT_ERROR | MYSQLI_REPORT_STRICT);

function getDBConnection(): mysqli {
    static $conn = null;
    if ($conn instanceof mysqli) {
        return $conn;
    }
    $c = inka_config();
    try {
        $conn = mysqli_init();
        $flags = 0;
        if ($c['DB_SSL']) {
            // Cifrado en tránsito app -> BD (H-GN-17), opcional
            $conn->ssl_set(null, null, $c['DB_SSL_CA'] ?: null, null, null);
            $flags = MYSQLI_CLIENT_SSL;
        }
        $conn->real_connect($c['DB_HOST'], $c['DB_USER'], $c['DB_PASS'], $c['DB_NAME'], $c['DB_PORT'], null, $flags);
        $conn->set_charset('utf8mb4');
    } catch (Throwable $e) {
        // Nunca mostrar el detalle al usuario (H-GN-12)
        error_log('INKA: error de conexión a BD: ' . $e->getMessage());
        http_response_code(503);
        exit('Servicio temporalmente no disponible.');
    }
    return $conn;
}
