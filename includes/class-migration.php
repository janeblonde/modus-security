<?php
namespace ModusSecurity;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * Takes over from the two plugins this one replaces:
 * "Simple 2FA" (simple-2fa-auth) and "Block access to REST API" (modus-block-users).
 *
 * Data is copied, not moved, because deleting Simple 2FA erases its own data.
 */
class Migration {

    const NOTICE_OPTION = 'modus_security_replaced';
    const LOG_OPTION    = 'modus_security_log_imported';

    public static function init() {
        add_action('deactivated_plugin', array(__CLASS__, 'on_deactivated'));
    }

    public static function legacy_login_active() {
        return defined('SIMPLE_2FA_VERSION');
    }

    /** Runs once activation has finished and been saved. */
    public static function on_activated($plugin, $network_wide) {
        if ($plugin !== plugin_basename(MODUS_SECURITY_FILE)) {
            return;
        }
        Logger::maybe_create_table();
        self::copy_data();
        Hardening::on_activate();
        Recorder::on_activate();

        $active = (array) get_option('active_plugins', array());
        if ($network_wide) {
            $active = array_merge($active, array_keys((array) get_site_option('active_sitewide_plugins', array())));
        }
        $replaced = array_values(array_filter($active, array(__CLASS__, 'is_legacy')));
        if ($replaced) {
            deactivate_plugins($replaced);
            update_option(self::NOTICE_OPTION, 1, false);
        }
    }

    /** Pick up anything that changed while Simple 2FA was still running. */
    public static function on_deactivated($plugin) {
        if (self::is_legacy($plugin)) {
            self::copy_data();
        }
    }

    public static function is_legacy($plugin) {
        return in_array(basename($plugin), array('simple-2fa-auth.php', 'modus-block-users.php'), true);
    }

    private static function copy_data() {
        global $wpdb;

        // 2FA enrolments. update_user_meta keeps persistent object caches right.
        $user_ids = $wpdb->get_col($wpdb->prepare(
            "SELECT old.user_id FROM {$wpdb->usermeta} old
             LEFT JOIN {$wpdb->usermeta} new ON new.user_id = old.user_id AND new.meta_key = %s
             WHERE old.meta_key = 'simple_2fa_secret' AND old.meta_value <> '' AND new.umeta_id IS NULL",
            Two_Factor::META_SECRET
        ));
        foreach ($user_ids as $user_id) {
            update_user_meta($user_id, Two_Factor::META_SECRET, get_user_meta($user_id, 'simple_2fa_secret', true));
            update_user_meta($user_id, Two_Factor::META_LAST_SLICE, (int) get_user_meta($user_id, 'simple_2fa_last_slice', true));
        }

        // Security log, once. The old table used site-local time.
        $old = $wpdb->prefix . 'simple_2fa_log';
        if (!get_option(self::LOG_OPTION) && $wpdb->get_var($wpdb->prepare('SHOW TABLES LIKE %s', $wpdb->esc_like($old))) === $old) {
            $new    = Logger::table();
            $offset = (int) round((float) get_option('gmt_offset') * HOUR_IN_SECONDS);
            $wpdb->query($wpdb->prepare(
                "INSERT INTO {$new} (created_at, event, user_id, user_login, ip, result, detail)
                 SELECT DATE_SUB(created_at, INTERVAL %d SECOND), event, user_id, user_login, ip, result, detail FROM {$old} ORDER BY id",
                $offset
            ));
            update_option(self::LOG_OPTION, 1, false);
        }
    }
}

// Registered on load, since plugins_loaded has already run in an activation request.
add_action('activated_plugin', array(Migration::class, 'on_activated'), 10, 2);
