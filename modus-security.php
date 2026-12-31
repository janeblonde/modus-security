<?php
/**
 * Plugin Name:       Modus Security
 * Plugin URI:        https://github.com/janeblonde/modus-security
 * Description:       Two-factor login, brute-force lockout, a private login address, REST API access control, a file scan and a security log.
 * Version:           1.8.0
 * Requires at least: 5.8
 * Requires PHP:      7.4
 * Author:            Modus
 * Author URI:        https://modus.ie
 * License:           GPL v2 or later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Update URI:        https://github.com/janeblonde/modus-security
 * Text Domain:       modus-security
 */

if (!defined('ABSPATH')) {
    exit;
}

// A second copy in another folder must not cause a fatal error.
if (defined('MODUS_SECURITY_VERSION')) {
    return;
}

define('MODUS_SECURITY_VERSION', '1.8.0');
define('MODUS_SECURITY_FILE', __FILE__);

foreach (array('settings', 'logger', 'migration', 'totp', 'two-factor', 'login-guard', 'login-url', 'rest-guard', 'hardening', 'updater', 'update-checker', 'scanner', 'recorder', 'remote', 'monitor', 'admin') as $modus_security_part) {
    require_once __DIR__ . '/includes/class-' . $modus_security_part . '.php';
}
unset($modus_security_part);

add_action('plugins_loaded', function () {
    ModusSecurity\Logger::init();
    ModusSecurity\Migration::init();
    ModusSecurity\Updater::init();
    ModusSecurity\Update_Checker::init();
    ModusSecurity\Scanner::init();
    ModusSecurity\Recorder::init();
    ModusSecurity\Monitor::init();
    if (is_admin()) {
        ModusSecurity\Admin::init();
    }

    // Recovery switch: define('MODUS_SECURITY_DISABLE', true) in wp-config.php.
    if (defined('MODUS_SECURITY_DISABLE') && MODUS_SECURITY_DISABLE) {
        return;
    }

    ModusSecurity\Hardening::init();

    if (ModusSecurity\Settings::get('rest_enabled')) {
        ModusSecurity\Rest_Guard::init();
    }

    // Never run two login systems at once: stand down while Simple 2FA is active.
    if (ModusSecurity\Migration::legacy_login_active()) {
        return;
    }
    if (ModusSecurity\Settings::get('lockout_enabled')) {
        ModusSecurity\Login_Guard::init();
    }
    if (ModusSecurity\Settings::get('login_url_enabled')) {
        ModusSecurity\Login_Url::init();
    }
    if (ModusSecurity\Settings::get('two_factor_enabled')) {
        ModusSecurity\Two_Factor::init();
    }
    ModusSecurity\Two_Factor::init_error_masking();

    // The periodic "is this admin email still correct?" screen interrupts the 2FA flow.
    add_filter('admin_email_check_interval', '__return_false');
});

register_deactivation_hook(__FILE__, function () {
    ModusSecurity\Logger::unschedule();
    ModusSecurity\Update_Checker::unschedule();
    ModusSecurity\Scanner::unschedule();
    ModusSecurity\Recorder::on_deactivate();
    ModusSecurity\Monitor::unschedule();
    ModusSecurity\Hardening::on_deactivate();
    // WordPress rebuilds this on the next request, without our login rule.
    delete_option('rewrite_rules');
});
