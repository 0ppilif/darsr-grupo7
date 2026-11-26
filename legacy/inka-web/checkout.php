<?php
session_start();
require_once 'config.php';

if (empty($_SESSION['carrito'])) {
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
    $cant = $_SESSION['carrito'][$id];
    $subtotal = (int) $row['precio'] * $cant;
    $total += $subtotal;
    $items[] = [
        'id' => $id,
        'nombre' => $row['nombre'],
        'precio' => (int) $row['precio'],
        'cantidad' => $cant,
        'subtotal' => $subtotal
    ];
}

$error = '';
$pedidoId = null;

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $nombre = trim($_POST['nombre'] ?? '');
    $rut = trim($_POST['rut'] ?? '');
    $email = trim($_POST['email'] ?? '');
    $telefono = trim($_POST['telefono'] ?? '');
    $direccion = trim($_POST['direccion'] ?? '');

    if ($nombre === '' || $rut === '' || $email === '' || $telefono === '' || $direccion === '') {
        $error = 'Todos los campos de identificación y despacho son obligatorios.';
    } else {
        $conn->begin_transaction();
        try {
            $stmtCli = $conn->prepare("INSERT INTO clientes (nombre, rut, email, telefono, direccion) VALUES (?, ?, ?, ?, ?)");
            $stmtCli->bind_param('sssss', $nombre, $rut, $email, $telefono, $direccion);
            $stmtCli->execute();
            $clienteId = $conn->insert_id;

            $estado = 'Registrado';
            $stmtPed = $conn->prepare("INSERT INTO pedidos (cliente_id, total, estado) VALUES (?, ?, ?)");
            $stmtPed->bind_param('iis', $clienteId, $total, $estado);
            $stmtPed->execute();
            $pedidoId = $conn->insert_id;

            $stmtDet = $conn->prepare("INSERT INTO detalle_pedido (pedido_id, producto_id, cantidad, precio) VALUES (?, ?, ?, ?)");
            $stmtStk = $conn->prepare("UPDATE productos SET stock = GREATEST(0, stock - ?) WHERE id = ?");

            foreach ($items as $it) {
                $stmtDet->bind_param('iiii', $pedidoId, $it['id'], $it['cantidad'], $it['precio']);
                $stmtDet->execute();

                $stmtStk->bind_param('ii', $it['cantidad'], $it['id']);
                $stmtStk->execute();
            }

            $conn->commit();
            $_SESSION['carrito'] = [];
        } catch (Throwable $e) {
            $conn->rollback();
            $error = 'Error al registrar el pedido en la base de datos: ' . $e->getMessage();
        }
    }
}
?>
<!DOCTYPE html>
<html lang="es">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Empresa INKA | Finalizar Compra</title>
    <link rel="stylesheet" href="styles.css">
</head>
<body>
<header>
    <div>
        <h1>EMPRESA INKA</h1>
        <span class="subtitle">Registro de Orden de Compra</span>
    </div>
    <nav>
        <a href="index.php">Catálogo</a>
        <a href="carrito.php">Carrito</a>
        <a href="admin.php">Administración</a>
    </nav>
</header>

<div class="container">
    <?php if ($pedidoId !== null): ?>
        <div class="card">
            <div class="alert alert-success">
                Orden de compra <strong>#<?php echo $pedidoId; ?></strong> registrada exitosamente por un total de <strong>$<?php echo number_format($total, 0, ',', '.'); ?> CLP</strong>.
            </div>
            <a href="index.php" class="btn">Volver al catálogo</a>
        </div>
    <?php else: ?>
        <?php if ($error !== ''): ?>
            <div class="alert alert-error"><?php echo htmlspecialchars($error); ?></div>
        <?php endif; ?>

        <div class="card">
            <h2>Datos Personales y Facturación del Cliente</h2>
            <p style="color:#475569; margin-bottom:1rem;">Total a pagar: <strong>$<?php echo number_format($total, 0, ',', '.'); ?> CLP</strong></p>

            <form method="POST" action="checkout.php">
                <div class="form-group">
                    <label for="nombre">Nombre Completo o Razón Social</label>
                    <input type="text" id="nombre" name="nombre" required>
                </div>
                <div class="form-group">
                    <label for="rut">RUT</label>
                    <input type="text" id="rut" name="rut" placeholder="12.345.678-9" required>
                </div>
                <div class="form-group">
                    <label for="email">Correo Electrónico Corporativo</label>
                    <input type="email" id="email" name="email" required>
                </div>
                <div class="form-group">
                    <label for="telefono">Teléfono de Contacto</label>
                    <input type="text" id="telefono" name="telefono" placeholder="+56 9 1234 5678" required>
                </div>
                <div class="form-group">
                    <label for="direccion">Dirección de Despacho / Facturación</label>
                    <input type="text" id="direccion" name="direccion" required>
                </div>
                <button type="submit" class="btn btn-success">Confirmar Pedido</button>
            </form>
        </div>
    <?php endif; ?>
</div>
</body>
</html>
