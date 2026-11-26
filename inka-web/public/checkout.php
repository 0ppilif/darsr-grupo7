<?php
require_once __DIR__ . '/../includes/security.php';
require_once __DIR__ . '/../includes/layout.php';
inka_bootstrap();

if (empty($_SESSION['carrito']) || !is_array($_SESSION['carrito'])) {
    header('Location: index.php');
    exit;
}

$conn = getDBConnection();
$ids = array_map('intval', array_keys($_SESSION['carrito']));
$placeholders = implode(',', array_fill(0, count($ids), '?'));
$types = str_repeat('i', count($ids));

$stmt = $conn->prepare("SELECT id, nombre, precio, stock FROM productos WHERE id IN ($placeholders)");
$stmt->bind_param($types, ...$ids);
$stmt->execute();
$res = $stmt->get_result();

$items = [];
$total = 0;
while ($row = $res->fetch_assoc()) {
    $id = (int) $row['id'];
    $cant = (int) $_SESSION['carrito'][$id];
    $subtotal = (int) $row['precio'] * $cant;
    $total += $subtotal;
    $items[] = ['id' => $id, 'nombre' => $row['nombre'], 'precio' => (int) $row['precio'], 'cantidad' => $cant, 'subtotal' => $subtotal];
}

$error = '';
$pedidoId = null;
$old = ['nombre' => '', 'rut' => '', 'email' => '', 'telefono' => '', 'direccion' => ''];

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    csrf_check();
    foreach ($old as $k => $_) {
        $old[$k] = trim((string) ($_POST[$k] ?? ''));
    }
    $nombre = $old['nombre'];
    $rut = $old['rut'];
    $email = $old['email'];
    $telefono = $old['telefono'];
    $direccion = $old['direccion'];

    if ($nombre === '' || $rut === '' || $email === '' || $telefono === '' || $direccion === '') {
        $error = 'Todos los campos de identificación y despacho son obligatorios.';
    } elseif (mb_strlen($nombre) > 150 || mb_strlen($direccion) > 255 || mb_strlen($telefono) > 30) {
        $error = 'Uno o más campos exceden el largo permitido.';
    } elseif (!rut_valido($rut)) {
        $error = 'El RUT ingresado no es válido.';
    } elseif (!filter_var($email, FILTER_VALIDATE_EMAIL) || mb_strlen($email) > 150) {
        $error = 'El correo electrónico no es válido.';
    } elseif (!preg_match('/^\+?[0-9 ]{8,20}$/', $telefono)) {
        $error = 'El teléfono no es válido.';
    } elseif (empty($items)) {
        $error = 'El carrito está vacío.';
    } else {
        $conn->begin_transaction();
        try {
            $stmtCli = $conn->prepare('INSERT INTO clientes (nombre, rut, email, telefono, direccion) VALUES (?, ?, ?, ?, ?)');
            $stmtCli->bind_param('sssss', $nombre, $rut, $email, $telefono, $direccion);
            $stmtCli->execute();
            $clienteId = $conn->insert_id;

            $estado = 'Registrado';
            $stmtPed = $conn->prepare('INSERT INTO pedidos (cliente_id, total, estado) VALUES (?, ?, ?)');
            $stmtPed->bind_param('iis', $clienteId, $total, $estado);
            $stmtPed->execute();
            $pedidoId = $conn->insert_id;

            $stmtDet = $conn->prepare('INSERT INTO detalle_pedido (pedido_id, producto_id, cantidad, precio) VALUES (?, ?, ?, ?)');
            // Descuento atómico: solo si hay stock suficiente (H-GN-18)
            $stmtStk = $conn->prepare('UPDATE productos SET stock = stock - ? WHERE id = ? AND stock >= ?');

            foreach ($items as $it) {
                $stmtStk->bind_param('iii', $it['cantidad'], $it['id'], $it['cantidad']);
                $stmtStk->execute();
                if ($stmtStk->affected_rows !== 1) {
                    throw new RuntimeException('stock insuficiente producto ' . $it['id']);
                }
                $stmtDet->bind_param('iiii', $pedidoId, $it['id'], $it['cantidad'], $it['precio']);
                $stmtDet->execute();
            }

            $conn->commit();
            $_SESSION['carrito'] = [];
            inka_audit('pedido_registrado', ['pedido' => $pedidoId, 'total' => $total]);
        } catch (Throwable $e) {
            $conn->rollback();
            $pedidoId = null;
            // Detalle solo en el log del servidor (H-GN-12)
            error_log('INKA checkout: ' . $e->getMessage());
            $error = 'No fue posible registrar el pedido. Verifique el stock disponible o intente nuevamente.';
        }
    }
}

inka_header('Finalizar Compra', 'Registro de Orden de Compra');
?>
<div class="container">
    <?php if ($pedidoId !== null): ?>
        <div class="card">
            <div class="alert alert-success">
                Orden de compra <strong>#<?= (int) $pedidoId ?></strong> registrada exitosamente por un total de <strong>$<?= number_format($total, 0, ',', '.') ?> CLP</strong>.
            </div>
            <a href="index.php" class="btn">Volver al catálogo</a>
        </div>
    <?php else: ?>
        <?php if ($error !== ''): ?>
            <div class="alert alert-error"><?= e($error) ?></div>
        <?php endif; ?>

        <div class="card">
            <h2>Datos Personales y Facturación del Cliente</h2>
            <p style="color:#475569; margin-bottom:1rem;">Total a pagar: <strong>$<?= number_format($total, 0, ',', '.') ?> CLP</strong></p>
            <p style="color:#475569; font-size:0.85rem; margin-bottom:1rem;">
                Sus datos personales se tratan conforme a la Ley N° 21.719 y se usan exclusivamente para gestionar este pedido.
            </p>

            <form method="POST" action="checkout.php" autocomplete="on">
                <?= csrf_field() ?>
                <div class="form-group">
                    <label for="nombre">Nombre Completo o Razón Social</label>
                    <input type="text" id="nombre" name="nombre" maxlength="150" value="<?= e($old['nombre']) ?>" required>
                </div>
                <div class="form-group">
                    <label for="rut">RUT</label>
                    <input type="text" id="rut" name="rut" maxlength="12" placeholder="12.345.678-9" value="<?= e($old['rut']) ?>" required>
                </div>
                <div class="form-group">
                    <label for="email">Correo Electrónico Corporativo</label>
                    <input type="email" id="email" name="email" maxlength="150" value="<?= e($old['email']) ?>" required>
                </div>
                <div class="form-group">
                    <label for="telefono">Teléfono de Contacto</label>
                    <input type="text" id="telefono" name="telefono" maxlength="20" placeholder="+56 9 1234 5678" value="<?= e($old['telefono']) ?>" required>
                </div>
                <div class="form-group">
                    <label for="direccion">Dirección de Despacho / Facturación</label>
                    <input type="text" id="direccion" name="direccion" maxlength="255" value="<?= e($old['direccion']) ?>" required>
                </div>
                <button type="submit" class="btn btn-success">Confirmar Pedido</button>
            </form>
        </div>
    <?php endif; ?>
</div>
<?php inka_footer();
