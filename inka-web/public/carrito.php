<?php
require_once __DIR__ . '/../includes/security.php';
require_once __DIR__ . '/../includes/layout.php';
inka_bootstrap();

if (!isset($_SESSION['carrito']) || !is_array($_SESSION['carrito'])) {
    $_SESSION['carrito'] = [];
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    csrf_check();
    if (isset($_POST['eliminar_id'])) {
        unset($_SESSION['carrito'][(int) $_POST['eliminar_id']]);
    } elseif (isset($_POST['vaciar'])) {
        $_SESSION['carrito'] = [];
    }
}

$items = [];
$totalGeneral = 0;

if (!empty($_SESSION['carrito'])) {
    $conn = getDBConnection();
    $ids = array_map('intval', array_keys($_SESSION['carrito']));
    $placeholders = implode(',', array_fill(0, count($ids), '?'));
    $types = str_repeat('i', count($ids));

    $stmt = $conn->prepare("SELECT id, nombre, precio, stock FROM productos WHERE id IN ($placeholders)");
    $stmt->bind_param($types, ...$ids);
    $stmt->execute();
    $res = $stmt->get_result();

    $vistos = [];
    while ($row = $res->fetch_assoc()) {
        $id = (int) $row['id'];
        $vistos[] = $id;
        $cant = (int) $_SESSION['carrito'][$id];
        $subtotal = (int) $row['precio'] * $cant;
        $totalGeneral += $subtotal;
        $items[] = ['id' => $id, 'nombre' => $row['nombre'], 'precio' => (int) $row['precio'], 'cantidad' => $cant, 'subtotal' => $subtotal];
    }
    // Elimina del carrito los IDs que no existen en BD
    foreach (array_diff($ids, $vistos) as $huerfano) {
        unset($_SESSION['carrito'][$huerfano]);
    }
}

inka_header('Carrito de Operaciones', 'Carrito de Operaciones Corporativas');
?>
<div class="container">
    <div class="card">
        <h2>Detalle del Carrito</h2>
        <?php if (empty($items)): ?>
            <p style="margin: 1rem 0; color:#475569;">No existen productos seleccionados en su carrito.</p>
            <a href="index.php" class="btn">Volver al catálogo</a>
        <?php else: ?>
            <table>
                <thead>
                    <tr><th>Producto / Servicio</th><th>Precio Unitario</th><th>Cantidad</th><th>Subtotal</th><th>Acción</th></tr>
                </thead>
                <tbody>
                    <?php foreach ($items as $item): ?>
                        <tr>
                            <td><?= e($item['nombre']) ?></td>
                            <td>$<?= number_format($item['precio'], 0, ',', '.') ?></td>
                            <td><?= (int) $item['cantidad'] ?></td>
                            <td>$<?= number_format($item['subtotal'], 0, ',', '.') ?></td>
                            <td>
                                <form method="POST" action="carrito.php" style="display:inline;">
                                    <?= csrf_field() ?>
                                    <input type="hidden" name="eliminar_id" value="<?= (int) $item['id'] ?>">
                                    <button type="submit" class="btn btn-danger" style="padding:0.35rem 0.7rem;">Quitar</button>
                                </form>
                            </td>
                        </tr>
                    <?php endforeach; ?>
                </tbody>
            </table>

            <div style="margin-top: 1.5rem; display:flex; justify-content:space-between; align-items:center;">
                <h3>Total Pedido: $<?= number_format($totalGeneral, 0, ',', '.') ?> CLP</h3>
                <div>
                    <form method="POST" action="carrito.php" style="display:inline; margin-right:0.5rem;">
                        <?= csrf_field() ?>
                        <button type="submit" name="vaciar" value="1" class="btn btn-danger">Vaciar carrito</button>
                    </form>
                    <a href="checkout.php" class="btn btn-success">Continuar a Checkout</a>
                </div>
            </div>
        <?php endif; ?>
    </div>
</div>
<?php inka_footer();
