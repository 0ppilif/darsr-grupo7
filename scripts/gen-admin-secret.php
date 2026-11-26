<?php
/**
 * Genera el hash de contraseña y el secreto TOTP del administrador del panel.
 * Uso (en la instancia web):  php scripts/gen-admin-secret.php
 * Copie las líneas resultantes en /etc/inka/inka.ini y registre el secreto
 * en Google/Microsoft Authenticator (o escanee la URL otpauth:// como QR).
 */
if (PHP_SAPI !== 'cli') {
    exit("Solo CLI\n");
}
fwrite(STDOUT, 'Usuario administrador [admin.inka]: ');
$user = trim(fgets(STDIN)) ?: 'admin.inka';
fwrite(STDOUT, 'Contraseña (mín. 14 caracteres): ');
system('stty -echo 2>/dev/null');
$pass = trim(fgets(STDIN));
system('stty echo 2>/dev/null');
fwrite(STDOUT, "\n");
if (strlen($pass) < 14) {
    exit("La contraseña debe tener al menos 14 caracteres.\n");
}
$alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
$secret = '';
for ($i = 0; $i < 32; $i++) {
    $secret .= $alphabet[random_int(0, 31)];
}
$hash = password_hash($pass, PASSWORD_BCRYPT, ['cost' => 12]);
echo "\n; ---- pegar en /etc/inka/inka.ini ----\n";
echo "ADMIN_USER = $user\n";
echo "ADMIN_PASS_HASH = \"$hash\"\n";
echo "ADMIN_TOTP_SECRET = $secret\n\n";
echo "URL para app autenticadora (convertir a QR o ingresar el secreto manualmente):\n";
echo 'otpauth://totp/EmpresaINKA:' . rawurlencode($user) . "?secret=$secret&issuer=EmpresaINKA\n";
