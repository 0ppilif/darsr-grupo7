<?php
function inka_header(string $titulo, string $subtitulo, string $h1 = 'EMPRESA INKA'): void {
    $items = array_sum($_SESSION['carrito'] ?? []);
    ?>
<!DOCTYPE html>
<html lang="es">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Empresa INKA | <?= e($titulo) ?></title>
    <link rel="stylesheet" href="styles.css">
</head>
<body>
<header>
    <div>
        <h1><?= e($h1) ?></h1>
        <span class="subtitle"><?= e($subtitulo) ?></span>
    </div>
    <nav>
        <a href="index.php">Catálogo</a>
        <a href="carrito.php">Carrito (<?= (int) $items ?>)</a>
        <?php if (admin_logged_in()): ?>
            <a href="admin.php">Administración</a>
            <a href="logout.php">Salir</a>
        <?php else: ?>
            <a href="login.php">Acceso interno</a>
        <?php endif; ?>
    </nav>
</header>
<?php
}

function inka_footer(): void {
    ?>
<footer>
    Empresa INKA &copy; 2026 — Plataforma Comercial Corporativa
</footer>
</body>
</html>
<?php
}
