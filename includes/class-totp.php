<?php
namespace ModusSecurity;

if (!defined('ABSPATH')) {
    exit;
}

/** Time-based one-time passwords (RFC 6238: SHA-1, 6 digits, 30 seconds). */
class Totp {

    const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

    /** 160-bit secret, as RFC 4226 recommends. */
    public static function generate_secret() {
        $secret = '';
        for ($i = 0; $i < 32; $i++) {
            $secret .= self::ALPHABET[random_int(0, 31)];
        }
        return $secret;
    }

    public static function code($secret, $slice) {
        $hash   = hash_hmac('sha1', pack('N2', 0, $slice), self::base32_decode($secret), true);
        $offset = ord($hash[19]) & 0x0F;
        $value  = unpack('N', substr($hash, $offset, 4))[1] & 0x7FFFFFFF;
        return str_pad((string) ($value % 1000000), 6, '0', STR_PAD_LEFT);
    }

    /**
     * Check a code, allowing one step of clock drift either way.
     *
     * @return int|false The matching time slice, used for replay protection.
     */
    public static function match($secret, $code) {
        if (!preg_match('/^\d{6}$/D', $code)) {
            return false;
        }
        $now = (int) floor(time() / 30);
        for ($slice = $now - 1; $slice <= $now + 1; $slice++) {
            if (hash_equals(self::code($secret, $slice), $code)) {
                return $slice;
            }
        }
        return false;
    }

    public static function uri($secret, $account, $issuer) {
        $issuer = rawurlencode($issuer);
        return 'otpauth://totp/' . $issuer . ':' . rawurlencode($account) . '?secret=' . $secret . '&issuer=' . $issuer;
    }

    private static function base32_decode($secret) {
        $out    = '';
        $buffer = 0;
        $bits   = 0;
        foreach (str_split(strtoupper($secret)) as $char) {
            $value = strpos(self::ALPHABET, $char);
            if ($value === false) {
                continue;
            }
            $buffer = ($buffer << 5) | $value;
            $bits  += 5;
            if ($bits >= 8) {
                $bits  -= 8;
                $out   .= chr(($buffer >> $bits) & 0xFF);
                $buffer &= (1 << $bits) - 1;
            }
        }
        return $out;
    }
}
