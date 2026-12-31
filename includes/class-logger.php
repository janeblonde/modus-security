<?php
namespace ModusSecurity;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * Security log in its own table, pruned daily by age and row count.
 * Times are stored in UTC.
 */
class Logger {

    const DB_VERSION     = '1';
    const OPTION_VERSION = 'modus_security_db_version';
    const CRON_HOOK      = 'modus_security_prune_log';

    public static function init() {
        self::maybe_create_table();
        add_action(self::CRON_HOOK, array(__CLASS__, 'prune'));
        if (!wp_next_scheduled(self::CRON_HOOK)) {
            wp_schedule_event(time() + HOUR_IN_SECONDS, 'daily', self::CRON_HOOK);
        }
    }

    public static function unschedule() {
        wp_clear_scheduled_hook(self::CRON_HOOK);
    }

    public static function table() {
        global $wpdb;
        return $wpdb->prefix . 'modus_security_log';
    }

    public static function retention_days() {
        return max(1, (int) Settings::filter('log_retention_days', 'simple_2fa_log_retention_days', 30));
    }

    public static function max_rows() {
        return max(1, (int) Settings::filter('log_max_rows', 'simple_2fa_log_max_rows', 10000));
    }

    public static function maybe_create_table() {
        global $wpdb;
        if (get_option(self::OPTION_VERSION) === self::DB_VERSION) {
            return;
        }
        $table   = self::table();
        $charset = $wpdb->get_charset_collate();
        require_once ABSPATH . 'wp-admin/includes/upgrade.php';
        dbDelta("CREATE TABLE {$table} (
            id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
            created_at datetime NOT NULL,
            event varchar(40) NOT NULL,
            user_id bigint(20) unsigned NULL,
            user_login varchar(191) NULL,
            ip varchar(45) NULL,
            result varchar(20) NULL,
            detail varchar(255) NULL,
            PRIMARY KEY  (id),
            KEY created_at (created_at),
            KEY event (event)
        ) {$charset};");
        update_option(self::OPTION_VERSION, self::DB_VERSION);
    }

    /**
     * @param string $event Event slug, see event_label().
     * @param array  $args  Optional: user_id, user_login, result, detail.
     */
    public static function log($event, array $args = array()) {
        global $wpdb;

        $user_id = empty($args['user_id']) ? null : (int) $args['user_id'];
        $login   = isset($args['user_login']) ? (string) $args['user_login'] : null;
        if ($user_id && $login === null) {
            $user  = get_user_by('id', $user_id);
            $login = $user ? $user->user_login : null;
        }

        $row = array(
            'created_at' => current_time('mysql', true),
            'event'      => substr((string) $event, 0, 40),
            'user_id'    => $user_id,
            'user_login' => $login === null ? null : mb_substr($login, 0, 191),
            'ip'         => substr(self::client_ip(), 0, 45),
            'result'     => isset($args['result']) ? substr((string) $args['result'], 0, 20) : null,
            'detail'     => isset($args['detail']) ? mb_substr((string) $args['detail'], 0, 255) : null,
        );

        // A logging failure must never break a login.
        $suppress = $wpdb->suppress_errors(true);
        $wpdb->insert(self::table(), $row, array('%s', '%s', '%d', '%s', '%s', '%s', '%s'));
        $wpdb->suppress_errors($suppress);

        /** Fires after each security event, with the stored row. */
        do_action('modus_security_event', $row);
    }

    /** Visitor IP. Filter this if the site sits behind a proxy that hides it. */
    public static function client_ip() {
        $ip = isset($_SERVER['REMOTE_ADDR']) ? sanitize_text_field(wp_unslash($_SERVER['REMOTE_ADDR'])) : '0.0.0.0';
        return (string) Settings::filter('client_ip', 'modus_hlm_client_ip', $ip);
    }

    public static function prune() {
        global $wpdb;
        $table  = self::table();
        $cutoff = gmdate('Y-m-d H:i:s', time() - self::retention_days() * DAY_IN_SECONDS);
        $wpdb->query($wpdb->prepare("DELETE FROM {$table} WHERE created_at < %s", $cutoff));

        $excess = self::count_events() - self::max_rows();
        if ($excess > 0) {
            $wpdb->query($wpdb->prepare("DELETE FROM {$table} ORDER BY id ASC LIMIT %d", $excess));
        }
    }

    public static function get_events($per_page, $page) {
        global $wpdb;
        $table = self::table();
        return $wpdb->get_results($wpdb->prepare(
            "SELECT * FROM {$table} ORDER BY id DESC LIMIT %d OFFSET %d",
            $per_page,
            max(0, ($page - 1) * $per_page)
        ));
    }

    /** Entries newer than an id, oldest first. */
    public static function get_events_after($id, $limit) {
        global $wpdb;
        $table = self::table();
        return $wpdb->get_results($wpdb->prepare("SELECT * FROM {$table} WHERE id > %d ORDER BY id ASC LIMIT %d", $id, $limit));
    }

    public static function last_id() {
        global $wpdb;
        return (int) $wpdb->get_var('SELECT MAX(id) FROM ' . self::table());
    }

    public static function count_events() {
        global $wpdb;
        return (int) $wpdb->get_var('SELECT COUNT(*) FROM ' . self::table());
    }

    public static function clear() {
        global $wpdb;
        $wpdb->query('DELETE FROM ' . self::table());
    }

    public static function event_label($event) {
        $labels = array(
            'login_success' => __('Login success', 'modus-security'),
            'login_failed'  => __('Login failed', 'modus-security'),
            'lockout'       => __('Login lockout', 'modus-security'),
            '2fa_setup'     => __('2FA enrolled', 'modus-security'),
            '2fa_reset'     => __('2FA reset', 'modus-security'),
            '2fa_failed'    => __('2FA code failed', 'modus-security'),
            '2fa_locked'    => __('2FA lockout', 'modus-security'),
            'hardening_on'  => __('Hardening switched on', 'modus-security'),
            'hardening_off' => __('Hardening switched off', 'modus-security'),
            'remote_update' => __('Update from the dashboard', 'modus-security'),
            'file_scan'     => __('File scan', 'modus-security'),
            'recorder_on'   => __('Access and error logs switched on', 'modus-security'),
            'recorder_off'  => __('Access and error logs switched off', 'modus-security'),
        );
        return isset($labels[$event]) ? $labels[$event] : $event;
    }
}
