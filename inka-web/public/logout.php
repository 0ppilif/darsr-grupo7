<?php
require_once __DIR__ . '/../includes/security.php';
inka_bootstrap();

if (!empty($_SESSION['admin'])) {
    inka_audit('admin_logout', ['user' => $_SESSION['admin']]);
}
$_SESSION = [];
session_regenerate_id(true);
session_destroy();
header('Location: index.php');
exit;
