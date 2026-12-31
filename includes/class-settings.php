<?php
namespace ModusSecurity;

if (!defined('ABSPATH')) {
    exit;
}

/** Plugin settings, stored in one option. */
class Settings {

    const OPTION = 'modus_security_settings';

    public static function defaults() {
        return array(
            'two_factor_enabled' => 1,
            'lockout_enabled'    => 1,
            'login_url_enabled'  => 1,
            'login_slug'         => 'signin',
            'rest_enabled'       => 1,
            'rest_mode'          => 'all', // 'all' or 'users'
            'hourly_updates'     => 1,
            'remote_updates'     => 1,
            'file_scan'          => 1,
        );
    }

    public static function get($key) {
        $saved = get_option(self::OPTION, array());
        $all   = array_merge(self::defaults(), is_array($saved) ? $saved : array());
        return $all[$key];
    }

    /**
     * Apply a modus_security_* filter after its equivalent from Simple 2FA, so
     * overrides already in place on existing sites keep working.
     */
    public static function filter($name, $legacy_name, $value) {
        return apply_filters('modus_security_' . $name, apply_filters($legacy_name, $value));
    }

    /** Sanitize callback for the settings form. */
    public static function sanitize($input) {
        $input = is_array($input) ? $input : array();
        $clean = array();
        foreach (array('two_factor_enabled', 'lockout_enabled', 'login_url_enabled', 'rest_enabled', 'hourly_updates', 'remote_updates', 'file_scan') as $key) {
            $clean[$key] = empty($input[$key]) ? 0 : 1;
        }
        $clean['rest_mode'] = (isset($input['rest_mode']) && $input['rest_mode'] === 'users') ? 'users' : 'all';

        $slug     = isset($input['login_slug']) ? sanitize_title($input['login_slug']) : '';
        $reserved = array('', 'wp-admin', 'wp-login', 'wp-login-php', 'wp-content', 'wp-includes', 'wp-json', 'feed', 'login', 'admin');
        if (in_array($slug, $reserved, true) || get_page_by_path($slug, OBJECT, array('page', 'post'))) {
            add_settings_error(self::OPTION, 'login_slug', __('That login address is reserved, easily guessed or already used by a page, so the previous one was kept.', 'modus-security'));
            $slug = self::get('login_slug');
        }
        $clean['login_slug'] = $slug;
        return $clean;
    }
}
