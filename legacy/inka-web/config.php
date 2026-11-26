<?php
define('DB_HOST', '200.100.0.3');
define('DB_USER', 'inka_app');
define('DB_PASS', 'Inka2026!');
define('DB_NAME', 'inka_db');
define('DB_PORT', 3306);

mysqli_report(MYSQLI_REPORT_ERROR | MYSQLI_REPORT_STRICT);

function getDBConnection(): mysqli {
    $conn = new mysqli(DB_HOST, DB_USER, DB_PASS, DB_NAME, DB_PORT);
    $conn->set_charset('utf8mb4');
    return $conn;
}
?>
