<?php
namespace ModusSecurity;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * Looks for WordPress, plugin and theme updates every hour instead of every
 * twelve. It only checks: it never installs anything.
 */
class Update_Checker {

    const CRON_HOOK = 'modus_security_check_updates';

    public static function init() {
        add_action(self::CRON_HOOK, array(__CLASS__, 'run'));
        $wanted = Settings::get('hourly_updates') && is_main_site();
        $next   = wp_next_scheduled(self::CRON_HOOK);
        if ($wanted && !$next) {
            wp_schedule_event(time() + MINUTE_IN_SECONDS, 'hourly', self::CRON_HOOK);
        } elseif (!$wanted && $next) {
            self::unschedule();
        }
    }

    public static function unschedule() {
        wp_clear_scheduled_hook(self::CRON_HOOK);
    }

    public static function run() {
        // WordPress skips a check if the last one was recent, so make it look old.
        add_filter('site_transient_update_plugins', array(__CLASS__, 'expire'), 99);
        add_filter('site_transient_update_themes', array(__CLASS__, 'expire'), 99);
        // A scheduled core check also starts automatic installs. Leave those to
        // WordPress's own twice-daily run, so this changes only what is known.
        $installs = remove_action('wp_maybe_auto_update', 'wp_maybe_auto_update');

        // That run skips its installs if WordPress was checked in the last minute,
        // so when it is about to happen, let it do the check itself.
        $own_run = wp_next_scheduled('wp_version_check');
        if (!$own_run || $own_run > time() + 2 * MINUTE_IN_SECONDS) {
            wp_version_check();
        }
        wp_update_plugins();
        wp_update_themes();

        if ($installs) {
            add_action('wp_maybe_auto_update', 'wp_maybe_auto_update');
        }
        remove_filter('site_transient_update_plugins', array(__CLASS__, 'expire'), 99);
        remove_filter('site_transient_update_themes', array(__CLASS__, 'expire'), 99);
    }

    public static function expire($updates) {
        if (is_object($updates)) {
            $updates               = clone $updates;
            $updates->last_checked = 0;
        }
        return $updates;
    }

    /** @return int Time of the last plugin check, or 0. */
    public static function last_checked() {
        $updates = get_site_transient('update_plugins');
        return is_object($updates) && isset($updates->last_checked) ? (int) $updates->last_checked : 0;
    }
}
