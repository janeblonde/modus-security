<?php
namespace ModusSecurity;

use WP_Error;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * Sends reports to the WP Sitters dashboard, once an administrator has pasted
 * a connection key. Without a key nothing is sent.
 *
 * Nothing in the dashboard's reply is acted on. The dashboard can ask for a
 * report early, and that is all it can ask, so it cannot change this site.
 */
class Monitor {

    const ENDPOINT   = 'https://wpsitters.com/dashboard/report.php';
    const OPTION_KEY = 'modus_security_monitor_key';
    const OPTION     = 'modus_security_monitor';
    const CRON_HOOK  = 'modus_security_report';
    const SOON_HOOK  = 'modus_security_report_soon';
    const BATCH      = 500;

    public static function init() {
        add_action(self::CRON_HOOK, array(__CLASS__, 'run'));
        add_action(self::SOON_HOOK, array(__CLASS__, 'run'));
        $next = wp_next_scheduled(self::CRON_HOOK);
        if (self::is_connected()) {
            if (!$next) {
                wp_schedule_event(time() + HOUR_IN_SECONDS, 'hourly', self::CRON_HOOK);
            }
            add_action('modus_security_event', array(__CLASS__, 'report_soon'));
            add_action('init', array(__CLASS__, 'answer_refresh'), 0);
        } elseif ($next) {
            self::unschedule();
        }
    }

    public static function unschedule() {
        wp_clear_scheduled_hook(self::CRON_HOOK);
        wp_clear_scheduled_hook(self::SOON_HOOK);
    }

    public static function is_connected() {
        return self::key() !== '';
    }

    private static function key() {
        return (string) get_option(self::OPTION_KEY, '');
    }

    /** @return array last_id: last log entry sent. last_ok: time of the last report. error: latest failure, if any. refreshed: time on the last refresh request. */
    public static function status() {
        $status = get_option(self::OPTION, array());
        return array_merge(array('last_id' => 0, 'last_ok' => 0, 'error' => '', 'refreshed' => 0), is_array($status) ? $status : array());
    }

    /**
     * Connect and send the first report.
     *
     * @return true|WP_Error A connection that could not be tested is kept and tried again later.
     */
    public static function connect($key) {
        $key = trim((string) $key);
        if (!preg_match('/^wps_[0-9a-f]{40}$/D', $key)) {
            return new WP_Error('modus_monitor_key', __('That is not a connection key. Copy the whole key from the dashboard. It starts with wps_.', 'modus-security'));
        }
        update_option(self::OPTION_KEY, $key);
        update_option(self::OPTION, array(), false);
        $result = self::run();
        if (is_wp_error($result) && in_array($result->get_error_code(), array('modus_monitor_unknown_key', 'modus_monitor_other_site'), true)) {
            self::disconnect();
        }
        return $result;
    }

    public static function disconnect() {
        delete_option(self::OPTION_KEY);
        delete_option(self::OPTION);
        self::unschedule();
    }

    /** After a security event, report within about a minute. Several events share one report. */
    public static function report_soon() {
        if (!wp_next_scheduled(self::SOON_HOOK)) {
            wp_schedule_single_event(time() + MINUTE_IN_SECONDS, self::SOON_HOOK);
        }
    }

    /** Is this a refresh request from the dashboard? Each one is signed, recent, and works once. */
    private static function is_refresh(array $post) {
        if (!isset($post['modus_refresh'], $post['modus_signature']) || !is_string($post['modus_refresh']) || !is_string($post['modus_signature']) || !preg_match('/^[0-9]{10}$/D', $post['modus_refresh'])) {
            return false;
        }
        $time = (int) $post['modus_refresh'];
        // The dashboard holds only a hash of the key, so that is what signs the request.
        return hash_equals(hash_hmac('sha256', 'refresh|' . $time, hash('sha256', self::key())), $post['modus_signature'])
            && abs(time() - $time) <= 5 * MINUTE_IN_SECONDS
            && $time > self::status()['refreshed'];
    }

    /** Send a report at once when the dashboard asks. Any other request carries on as normal. */
    public static function answer_refresh() {
        // phpcs:ignore WordPress.Security.NonceVerification.Missing -- the request is signed instead.
        $post = wp_unslash($_POST);
        if (!self::is_refresh($post)) {
            return;
        }
        $status              = self::status();
        $status['refreshed'] = (int) $post['modus_refresh'];
        update_option(self::OPTION, $status, false);
        nocache_headers();
        wp_send_json(array('ok' => self::run() === true));
    }

    /** @return true|WP_Error */
    public static function run() {
        if (!self::is_connected()) {
            return new WP_Error('modus_monitor_off', __('This site is not connected.', 'modus-security'));
        }
        $status = self::status();
        // The log's numbering can start again after it has been cleared.
        if ($status['last_id'] > Logger::last_id()) {
            $status['last_id'] = 0;
        }
        $report = self::snapshot();
        for ($batch = 0; $batch < 5; $batch++) {
            $events           = Logger::get_events_after($status['last_id'], self::BATCH);
            $report['events'] = array_map(array(__CLASS__, 'event'), $events);
            $result           = self::send($report);
            if (is_wp_error($result)) {
                $status['error'] = $result->get_error_message();
                break;
            }
            $status['error']   = '';
            $status['last_ok'] = time();
            if ($events) {
                $status['last_id'] = (int) end($events)->id;
            }
            if (count($events) < self::BATCH) {
                break;
            }
        }
        if ($batch === 5) {
            self::report_soon();
        }
        update_option(self::OPTION, $status, false);
        return $result;
    }

    private static function event($row) {
        return array(
            'id'     => (int) $row->id,
            'time'   => $row->created_at,
            'event'  => $row->event,
            'user'   => $row->user_login,
            'ip'     => $row->ip,
            'result' => $row->result,
            'detail' => $row->detail,
        );
    }

    /** @return true|WP_Error */
    private static function send(array $report) {
        $response = wp_remote_post(apply_filters('modus_security_monitor_endpoint', self::ENDPOINT), array(
            'timeout'     => 15,
            'redirection' => 0,
            'user-agent'  => 'modus-security/' . MODUS_SECURITY_VERSION,
            'headers'     => array('Content-Type' => 'application/json', 'X-Modus-Key' => self::key()),
            'body'        => wp_json_encode($report, JSON_INVALID_UTF8_SUBSTITUTE),
        ));
        if (is_wp_error($response)) {
            /* translators: %s: technical reason */
            return new WP_Error('modus_monitor_network', sprintf(__('The dashboard could not be reached: %s', 'modus-security'), $response->get_error_message()));
        }
        $code  = (int) wp_remote_retrieve_response_code($response);
        $reply = json_decode(wp_remote_retrieve_body($response), true);
        if ($code === 200 && !empty($reply['ok'])) {
            return true;
        }
        $error = is_array($reply) && isset($reply['error']) ? $reply['error'] : '';
        if ($error === 'unknown_key') {
            return new WP_Error('modus_monitor_unknown_key', __('The dashboard does not recognise this key. The site may have been removed there, or given a new key.', 'modus-security'));
        }
        if ($error === 'other_site') {
            return new WP_Error('modus_monitor_other_site', __('This key is already used by another site address. Make a new key for this site in the dashboard.', 'modus-security'));
        }
        /* translators: %d: HTTP status code */
        return new WP_Error('modus_monitor_reply', sprintf(__('The dashboard gave an unexpected answer (%d).', 'modus-security'), $code));
    }

    private static function snapshot() {
        global $wp_version;
        $settings = array();
        foreach (array('two_factor_enabled', 'lockout_enabled', 'login_url_enabled', 'rest_enabled', 'hourly_updates') as $name) {
            $settings[$name] = (bool) Settings::get($name);
        }
        // Without permalinks the private address is not in use, whatever the setting says.
        $settings['login_url_enabled'] = $settings['login_url_enabled'] && Login_Url::available();

        $hardening = array();
        foreach (array_keys(Hardening::options()) as $name) {
            $hardening[$name] = self::hardening($name);
        }
        list($plugins, $themes, $updates) = self::software();
        return array(
            'version'      => MODUS_SECURITY_VERSION,
            'url'          => home_url('/'),
            'wp'           => $wp_version,
            'php'          => PHP_VERSION,
            'disabled'     => defined('MODUS_SECURITY_DISABLE') && MODUS_SECURITY_DISABLE,
            'legacy_login' => Migration::legacy_login_active(),
            'settings'     => $settings,
            'hardening'    => $hardening,
            'updates'      => $updates,
            'plugins'      => $plugins,
            'themes'       => $themes,
        );
    }

    private static function hardening($name) {
        $elsewhere = Hardening::set_elsewhere($name);
        if ($elsewhere !== '') {
            return $elsewhere;
        }
        if (!Hardening::is_on($name)) {
            return 'off';
        }
        if (Hardening::is_missing($name)) {
            return 'missing';
        }
        return Hardening::is_unconfirmed($name) ? 'unconfirmed' : 'on';
    }

    /** @return array Installed plugins, installed themes, and the updates WordPress already knows about. */
    private static function software() {
        global $wp_version;
        if (!function_exists('get_plugins')) {
            require_once ABSPATH . 'wp-admin/includes/plugin.php';
        }
        $updates = array();
        $core    = get_site_transient('update_core');
        foreach (isset($core->updates) && is_array($core->updates) ? $core->updates : array() as $offer) {
            if (isset($offer->response, $offer->current) && $offer->response === 'upgrade' && version_compare($offer->current, $wp_version, '>')) {
                $updates[] = array('type' => 'WordPress', 'name' => 'WordPress', 'from' => $wp_version, 'to' => $offer->current);
                break;
            }
        }

        $plugins = array();
        $found   = get_site_transient('update_plugins');
        foreach (get_plugins() as $file => $plugin) {
            $active    = is_plugin_active($file);
            $plugins[] = array('name' => $plugin['Name'], 'version' => $plugin['Version'], 'active' => $active, 'status' => $active ? 'active' : 'inactive');
            $new       = isset($found->response[$file]->new_version) ? $found->response[$file]->new_version : '';
            if ($new !== '' && version_compare($new, $plugin['Version'], '>')) {
                $updates[] = array('type' => 'Plugin', 'name' => $plugin['Name'], 'from' => $plugin['Version'], 'to' => $new);
            }
        }

        // These always run, and WordPress does not check them for updates.
        foreach (get_mu_plugins() as $plugin) {
            $plugins[] = array('name' => $plugin['Name'], 'version' => $plugin['Version'], 'active' => true, 'status' => 'must_use');
        }

        $themes = array();
        $found  = get_site_transient('update_themes');
        foreach (wp_get_themes() as $slug => $theme) {
            $status = 'inactive';
            if ($slug === get_stylesheet()) {
                $status = 'active';
            } elseif ($slug === get_template()) {
                $status = 'parent';
            }
            $themes[] = array('name' => $theme->get('Name'), 'version' => $theme->get('Version'), 'status' => $status);
            $new = isset($found->response[$slug]['new_version']) ? $found->response[$slug]['new_version'] : '';
            if ($new !== '' && version_compare($new, $theme->get('Version'), '>')) {
                $updates[] = array('type' => 'Theme', 'name' => $theme->get('Name'), 'from' => $theme->get('Version'), 'to' => $new);
            }
        }
        return array($plugins, $themes, $updates);
    }
}
