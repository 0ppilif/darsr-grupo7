<?php
require_once __DIR__ . '/../includes/security.php';
require_once __DIR__ . '/../includes/layout.php';
inka_bootstrap();

if (!isset($_SESSION['carrito']) || !is_array($_SESSION['carrito'])) {
    $_SESSION['carrito'] = [];
}

$conn = getDBConnection();
$mensaje = '';
$error = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['producto_id'])) {
    csrf_check();
    $id = filter_var($_POST['producto_id'], FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);
    $cantidad = filter_var($_POST['cantidad'] ?? 1, FILTER_VALIDATE_INT, ['options' => ['min_range' => 1, 'max_range' => 99]]);

    if ($id === false || $cantidad === false) {
        $error = 'Solicitud inválida.';
    } else {
        // Validación de existencia y stock en servidor (H-GN-18)
        $stmt = $conn->prepare('SELECT stock FROM productos WHERE id = ?');
        $stmt->bind_param('i', $id);
        $stmt->execute();
        $row = $stmt->get_result()->fetch_assoc();
        $enCarrito = (int) ($_SESSION['carrito'][$id] ?? 0);
        if (!$row) {
            $error = 'El producto no existe.';
        } elseif ($enCarrito + $cantidad > (int) $row['stock']) {
            $error = 'No hay stock suficiente para la cantidad solicitada.';
        } else {
            $_SESSION['carrito'][$id] = $enCarrito + $cantidad;
            $mensaje = 'Producto agregado correctamente al carrito de operaciones.';
        }
    }
}

$busqueda = trim((string) ($_GET['q'] ?? ''));
$busqueda = mb_substr($busqueda, 0, 80);

if ($busqueda !== '') {
    $like = '%' . $busqueda . '%';
    $stmt = $conn->prepare('SELECT id, nombre, descripcion, precio, stock FROM productos WHERE nombre LIKE ? OR descripcion LIKE ? ORDER BY id ASC');
    $stmt->bind_param('ss', $like, $like);
    $stmt->execute();
    $resultado = $stmt->get_result();
} else {
    $resultado = $conn->query('SELECT id, nombre, descripcion, precio, stock FROM productos ORDER BY id ASC');
}

inka_header('Catálogo Comercial y Servicios', 'Soluciones Financieras y Tecnológicas Corporativas');
?>
<div class="container">
    <?php if ($mensaje !== ''): ?>
        <div class="alert alert-success"><?= e($mensaje) ?></div>
    <?php endif; ?>
    <?php if ($error !== ''): ?>
        <div class="alert alert-error"><?= e($error) ?></div>
    <?php endif; ?>

    <div class="card">
        <h2>Catálogo de Productos y Servicios Empresariales</h2>
        <p style="color:#475569; margin: 0.4rem 0 1rem;">Seleccione el equipamiento tecnológico o suscripción requerida para su organización.</p>
        <form method="GET" action="index.php" class="search-bar">
            <input type="text" name="q" maxlength="80" placeholder="Buscar por nombre o descripción..." value="<?= e($busqueda) ?>">
            <button type="submit" class="btn">Buscar</button>
            <?php if ($busqueda !== ''): ?>
                <a href="index.php" class="btn" style="background:#64748b;">Limpiar</a>
            <?php endif; ?>
        </form>
    </div>

    <div class="grid">
        <?php while ($prod = $resultado->fetch_assoc()): ?>
            <div class="product-card">
                <div>
                    <h3><?= e($prod['nombre']) ?></h3>
                    <p><?= e($prod['descripcion']) ?></p>
                </div>
                <div>
                    <div class="price">$<?= number_format((int) $prod['precio'], 0, ',', '.') ?> CLP</div>
                    <div class="stock">Stock disponible: <?= (int) $prod['stock'] ?> unidades</div>
                    <?php if ((int) $prod['stock'] > 0): ?>
                        <form method="POST" action="index.php">
                            <?= csrf_field() ?>
                            <input type="hidden" name="producto_id" value="<?= (int) $prod['id'] ?>">
                            <input type="hidden" name="cantidad" value="1">
                            <button type="submit" class="btn">Agregar al carrito</button>
                        </form>
                    <?php else: ?>
                        <span style="color:#dc2626; font-weight:600;">Sin stock</span>
                    <?php endif; ?>
                </div>
            </div>
        <?php endwhile; ?>
    </div>
</div>
<?php inka_footer();
