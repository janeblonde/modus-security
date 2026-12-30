<?php
namespace ModusSecurity;

use WP_Error;
use WP_User;

if (!defined('ABSPATH')) {
    exit;
}

/** Locks a username + IP pair after repeated failed passwords. */
class Login_Guard {

    const PREFIX = 'modus_security_fails_';

    public static function init() {
        // After core has checked the password (20), before the 2FA step (99).
        // An earlier error would be ignored by core's own password check.
        add_filter('authenticate', array(__CLASS__, 'block_if_locked'), 90, 2);
        add_action('wp_login_failed', array(__CLASS__, 'on_failure'), 10, 2);
        add_action('wp_login', array(__CLASS__, 'on_success'), 10, 2);
        add_filter('login_message', array(__CLASS__, 'lock_message'));
    }

    private static function config() {
        return array(
            'attempts' => max(1, (int) Settings::filter('max_attempts', 'modus_hlm_max_attempts', 3)),
            'window'   => max(1, (int) Settings::filter('window_seconds', 'modus_hlm_window_seconds', 20 * MINUTE_IN_SECONDS)),
            'lockout'  => max(1, (int) Settings::filter('lockout_seconds', 'modus_hlm_lockout_seconds', 20 * MINUTE_IN_SECONDS)),
        );
    }

    /** One key per account and IP, whether the user typed a username or an email. */
    private static function key($username) {
        $username = trim((string) $username);
        if (is_email($username)) {
            $user     = get_user_by('email', $username);
            $username = $user ? $user->user_login : $username;
        }
        return self::PREFIX . md5(strtolower($username) . '|' . Logger::client_ip());
    }

    private static function locked_until($username) {
        $data = get_transient(self::key($username));
        return is_array($data) && $data['lock_until'] > time() ? $data['lock_until'] : 0;
    }

    public static function block_if_locked($user, $username) {
        if (is_string($username) && $username !== '' && self::locked_until($username)) {
            return new WP_Error('modus_locked', __('Too many login attempts.', 'modus-security'));
        }
        return $user;
    }

    public static function on_failure($username, $error = null) {
        if (!is_string($username) || $username === '') {
            return;
        }
        // The 2FA prompt is not a failure, wrong codes have their own counter,
        // and attempts made during a lockout do not extend it.
        $code = is_wp_error($error) ? (string) $error->get_error_code() : '';
        if ($code === 'modus_locked' || strpos($code, 'modus_2fa_') === 0) {
            return;
        }

        $user = get_user_by(is_email($username) ? 'email' : 'login', $username);
        $who  = array(
            'user_id'    => $user ? $user->ID : null,
            'user_login' => $user ? $user->user_login : $username,
        );
        Logger::log('login_failed', $who + array('result' => 'fail'));

        $config = self::config();
        $key    = self::key($username);
        $now    = time();
        $data   = get_transient($key);
        if (!is_array($data) || $data['first'] + $config['window'] <= $now) {
            $data = array('count' => 0, 'first' => $now, 'lock_until' => 0);
        }
        $data['count']++;
        $ttl = max(1, $data['first'] + $config['window'] - $now);

        if ($data['count'] >= $config['attempts']) {
            $count = $data['count'];
            $ttl   = $config['lockout'];
            $data['lock_until'] = $now + $ttl;
            Logger::log('lockout', $who + array(
                'result' => 'locked',
                'detail' => sprintf('%d attempts; locked %d min', $count, (int) ceil($ttl / 60)),
            ));
        }
        set_transient($key, $data, $ttl);
    }

    public static function on_success($user_login, $user = null) {
        delete_transient(self::key($user_login));
        Logger::log('login_success', array(
            'user_id'    => $user instanceof WP_User ? $user->ID : null,
            'user_login' => $user_login,
            'result'     => 'success',
        ));
    }

    public static function lock_message($message) {
        $username = isset($_POST['log'], $_POST['pwd']) && !isset($_POST['modus_2fa_code']) ? wp_unslash($_POST['log']) : '';
        $until    = is_string($username) && $username !== '' ? self::locked_until($username) : 0;
        if (!$until) {
            return $message;
        }
        $minutes = (int) ceil(($until - time()) / 60);
        /* translators: %d: minutes until the lockout ends */
        $text = sprintf(__("you've been blocked for %d minutes!", 'modus-security'), $minutes);
        return '<p class="message" style="color:#d63638;font-weight:600;">' . esc_html($text) . '</p>' . $message;
    }
}
