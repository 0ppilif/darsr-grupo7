<?php
require_once __DIR__ . '/../includes/security.php';
require_once __DIR__ . '/../includes/layout.php';
inka_bootstrap();
require_admin();   // H-GN-10: el panel ya no es público

$verCompleto = isset($_GET['completo']) && $_GET['completo'] === '1';
inka_audit('admin_view_pedidos', ['user' => $_SESSION['admin'], 'datos_completos' => $verCompleto]);

$conn = getDBConnection();
$sql = 'SELECT p.id AS pedido_id, p.fecha, p.total, p.estado,
               c.nombre, c.rut, c.email, c.telefono, c.direccion
        FROM pedidos p
        INNER JOIN clientes c ON p.cliente_id = c.id
        ORDER BY p.fecha DESC
        LIMIT 500';
$resultado = $conn->query($sql);

inka_header('Panel de Administración', 'Gestión Interna de Pedidos y Datos de Clientes', 'EMPRESA INKA — PANEL DE ADMINISTRACIÓN');
?>
<div class="container">
    <div class="card">
        <h2>Listado General de Pedidos y Datos Personales de Clientes</h2>
        <p style="color:#475569; margin:0.4rem 0 1rem;">
            Sesión: <strong><?= e($_SESSION['admin']) ?></strong>. Los datos personales se muestran enmascarados por defecto
            (minimización, Ley 21.719). Cada consulta queda registrada en el log de auditoría.
            <?php if ($verCompleto): ?>
                <a href="admin.php">Ocultar datos</a>
            <?php else: ?>
                <a href="admin.php?completo=1">Ver datos completos (queda auditado)</a>
            <?php endif; ?>
        </p>
        <table>
            <thead>
                <tr>
                    <th>ID Pedido</th><th>Fecha</th><th>Cliente</th><th>RUT</th><th>Correo</th>
                    <th>Teléfono</th><th>Dirección</th><th>Total</th><th>Estado</th>
                </tr>
            </thead>
            <tbody>
                <?php while ($row = $resultado->fetch_assoc()): ?>
                    <tr>
                        <td>#<?= (int) $row['pedido_id'] ?></td>
                        <td><?= e($row['fecha']) ?></td>
                        <td><?= e($row['nombre']) ?></td>
                        <td><?= e($verCompleto ? $row['rut'] : mask_rut($row['rut'])) ?></td>
                        <td><?= e($verCompleto ? $row['email'] : preg_replace('/(?<=.).(?=[^@]*@)/u', '•', $row['email'])) ?></td>
                        <td><?= e($verCompleto ? $row['telefono'] : mask_phone($row['telefono'])) ?></td>
                        <td><?= e($verCompleto ? $row['direccion'] : mb_substr($row['direccion'], 0, 6) . '…') ?></td>
                        <td>$<?= number_format((int) $row['total'], 0, ',', '.') ?></td>
                        <td><?= e($row['estado']) ?></td>
                    </tr>
                <?php endwhile; ?>
            </tbody>
        </table>
    </div>
</div>
<?php inka_footer();
