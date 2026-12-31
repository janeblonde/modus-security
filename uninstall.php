<?php
/** Removes all Modus Security data when the plugin is deleted. */

if (!defined('WP_UNINSTALL_PLUGIN')) {
    exit;
}

function modus_security_uninstall_site() {
    global $wpdb;
    foreach (array('modus_security_settings', 'modus_security_db_version', 'modus_security_replaced', 'modus_security_log_imported', 'modus_security_hardening', 'modus_security_monitor_key', 'modus_security_monitor', 'modus_security_remote_time', 'modus_security_scan', 'modus_security_scan_state', 'modus_security_scan_table', 'modus_security_recorder') as $option) {
        delete_option($option);
    }
    foreach (array('_transient_modus_security_', '_transient_timeout_modus_security_') as $prefix) {
        $wpdb->query($wpdb->prepare("DELETE FROM {$wpdb->options} WHERE option_name LIKE %s", $wpdb->esc_like($prefix) . '%'));
    }
    $wpdb->query("DROP TABLE IF EXISTS {$wpdb->prefix}modus_security_log");
    $wpdb->query("DROP TABLE IF EXISTS {$wpdb->base_prefix}modus_security_files");
    wp_clear_scheduled_hook('modus_security_prune_log');
    wp_clear_scheduled_hook('modus_security_check_updates');
    wp_clear_scheduled_hook('modus_security_report');
    wp_clear_scheduled_hook('modus_security_report_soon');
    wp_clear_scheduled_hook('modus_security_scan');
    wp_clear_scheduled_hook('modus_security_scan_step');
    wp_clear_scheduled_hook('modus_security_send_logs');
}

if (is_multisite()) {
    foreach (get_sites(array('fields' => 'ids', 'number' => 0)) as $modus_security_site) {
        switch_to_blog($modus_security_site);
        modus_security_uninstall_site();
        restore_current_blog();
    }
} else {
    modus_security_uninstall_site();
}

foreach (array('modus_security_latest', 'modus_security_notes', 'modus_security_release') as $modus_security_transient) {
    delete_site_transient($modus_security_transient);
}
delete_metadata('user', 0, 'modus_security_2fa_secret', '', true);
delete_metadata('user', 0, 'modus_security_2fa_last_slice', '', true);
