<?php
/**
 * TOTP (RFC 6238) sin dependencias externas: SHA-1, 6 dígitos, paso de 30 s.
 * Compatible con Google Authenticator, Microsoft Authenticator, Authy, etc.
 */

function base32_decode_inka(string $b32): string {
    $alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    $b32 = strtoupper(preg_replace('/[^A-Za-z2-7]/', '', $b32));
    $bits = '';
    foreach (str_split($b32) as $ch) {
        $bits .= str_pad(decbin(strpos($alphabet, $ch)), 5, '0', STR_PAD_LEFT);
    }
    $out = '';
    foreach (str_split($bits, 8) as $byte) {
        if (strlen($byte) === 8) {
            $out .= chr(bindec($byte));
        }
    }
    return $out;
}

function totp_code(string $secretB32, int $counter): string {
    $key = base32_decode_inka($secretB32);
    $bin = pack('N*', 0) . pack('N*', $counter);
    $h = hash_hmac('sha1', $bin, $key, true);
    $o = ord($h[19]) & 0x0f;
    $num = ((ord($h[$o]) & 0x7f) << 24) | (ord($h[$o + 1]) << 16) | (ord($h[$o + 2]) << 8) | ord($h[$o + 3]);
    return str_pad((string) ($num % 1000000), 6, '0', STR_PAD_LEFT);
}

/** Acepta una ventana de ±1 paso (30 s) por desfase de reloj. */
function totp_verify(string $secretB32, string $otp): bool {
    if (!preg_match('/^\d{6}$/', $otp)) {
        return false;
    }
    $t = intdiv(time(), 30);
    for ($i = -1; $i <= 1; $i++) {
        if (hash_equals(totp_code($secretB32, $t + $i), $otp)) {
            return true;
        }
    }
    return false;
}
