<?php
require_once __DIR__ . '/../includes/security.php';
require_once __DIR__ . '/../includes/layout.php';
inka_bootstrap();

if (admin_logged_in()) {
    header('Location: admin.php');
    exit;
}

$error = '';
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    csrf_check();
    if (admin_locked()) {
        $error = 'Demasiados intentos fallidos. Espere unos minutos antes de reintentar.';
    } elseif (admin_login(
        trim((string) ($_POST['usuario'] ?? '')),
        (string) ($_POST['clave'] ?? ''),
        preg_replace('/\D/', '', (string) ($_POST['otp'] ?? ''))
    )) {
        header('Location: admin.php');
        exit;
    } else {
        $error = 'Credenciales o código MFA inválidos.';
    }
}

inka_header('Acceso Interno', 'Autenticación de personal autorizado (contraseña + MFA)');
?>
<div class="container" style="max-width:460px;">
    <div class="card">
        <h2>Acceso al Panel de Administración</h2>
        <?php if ($error !== ''): ?>
            <div class="alert alert-error"><?= e($error) ?></div>
        <?php endif; ?>
        <form method="POST" action="login.php" autocomplete="off">
            <?= csrf_field() ?>
            <div class="form-group">
                <label for="usuario">Usuario</label>
                <input type="text" id="usuario" name="usuario" maxlength="60" required>
            </div>
            <div class="form-group">
                <label for="clave">Contraseña</label>
                <input type="password" id="clave" name="clave" maxlength="128" required>
            </div>
            <div class="form-group">
                <label for="otp">Código MFA (app autenticadora, 6 dígitos)</label>
                <input type="text" id="otp" name="otp" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" required>
            </div>
            <button type="submit" class="btn">Ingresar</button>
        </form>
    </div>
</div>
<?php inka_footer();
