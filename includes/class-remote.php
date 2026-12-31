<?php
namespace ModusSecurity;

use WP_Error;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * Answers requests from the WP Sitters dashboard. There are three: send a
 * report now, scan the files, and install an update. An update is installed only if WordPress itself
 * offers it on this site, from its usual source, so the dashboard can never
 * choose what code is installed.
 */
class Remote {

    /** Time on the last request accepted. Each request has to be newer. */
    const OPTION_TIME = 'modus_security_remote_time';
    const AJAX_ACTION = 'modus_security_remote';
    const LOCK        = 'modus_security_update';

    public static function init() {
        // Some paid plugins look for their own updates only inside wp-admin, and admin-ajax.php counts as that.
        add_action('wp_ajax_nopriv_' . self::AJAX_ACTION, array(__CLASS__, 'answer'));
        // Where version 1.5.0 answered. The dashboard uses it until it has a report from this version.
        add_action('init', array(__CLASS__, 'answer_early'), 0);
    }

    public static function endpoint() {
        return admin_url('admin-ajax.php');
    }

    public static function answer_early() {
        if (!wp_doing_ajax()) {
            self::answer();
        }
    }

    /** Act on a request from the dashboard. Anything else carries on as normal. */
    public static function answer() {
        // phpcs:ignore WordPress.Security.NonceVerification.Missing -- the request is signed instead.
        $post = wp_unslash($_POST);
        foreach (array('modus_refresh' => 'refresh', 'modus_scan' => 'scan', 'modus_view' => 'view', 'modus_update' => 'update') as $field => $request) {
            if (!isset($post[$field])) {
                continue;
            }
            $type = isset($post['modus_type']) && is_string($post['modus_type']) ? $post['modus_type'] : '';
            $item = isset($post['modus_item']) && is_string($post['modus_item']) ? $post['modus_item'] : '';
            if (!self::accept($post[$field], isset($post['modus_signature']) ? $post['modus_signature'] : '', $request === 'update' ? "update|%d|$type|$item" : ($request === 'view' ? "view|%d|$item" : $request . '|%d'))) {
                return;
            }
            nocache_headers();
            if ($request === 'refresh') {
                Update_Checker::run();
                Recorder::run_soon();
                wp_send_json(array('ok' => Monitor::run() === true));
            }
            if ($request === 'scan') {
                if (!Scanner::is_on()) {
                    wp_send_json(array('ok' => false, 'error' => 'off'));
                }
                // The dashboard asks again until it is done.
                ob_start();
                $done = Scanner::step();
                ob_end_clean();
                wp_send_json(array('ok' => true, 'done' => $done === true, 'busy' => $done === null));
            }
            if ($request === 'view') {
                $file = Scanner::view($item);
                wp_send_json(is_wp_error($file) ? array('ok' => false, 'error' => $file->get_error_code()) : array('ok' => true) + $file);
            }
            $result = self::update($type, $item);
            wp_send_json(is_wp_error($result)
                ? array('ok' => false, 'error' => $result->get_error_code(), 'message' => $result->get_error_message())
                : array('ok' => true) + $result);
        }
    }

    /** Is the request signed by the dashboard, recent, and not used before? */
    private static function accept($time, $signature, $message) {
        if (!is_string($time) || !is_string($signature) || !preg_match('/^[0-9]{10}$/D', $time)) {
            return false;
        }
        // The dashboard holds only a hash of the key, so that is what signs the request.
        $expected = hash_hmac('sha256', str_replace('%d', $time, $message), Monitor::signing_key());
        if (!hash_equals($expected, $signature) || abs(time() - (int) $time) > 5 * MINUTE_IN_SECONDS || (int) $time <= (int) get_option(self::OPTION_TIME, 0)) {
            return false;
        }
        update_option(self::OPTION_TIME, (int) $time, false);
        return true;
    }

    /** Why updates cannot be installed from the dashboard: '' if they can, 'off' or 'files'. */
    public static function blocked() {
        if (!Settings::get('remote_updates')) {
            return 'off';
        }
        require_once ABSPATH . 'wp-admin/includes/file.php';
        return wp_is_file_mod_allowed('modus_security_remote_update') && get_filesystem_method() === 'direct' ? '' : 'files';
    }

    /** @return array|WP_Error version: now installed. checked: whether the site could be tested afterwards. */
    private static function update($type, $item) {
        $blocked = self::blocked();
        if ($blocked !== '') {
            return new WP_Error($blocked, $blocked === 'off'
                ? __('Updates from the dashboard are switched off on this site.', 'modus-security')
                : __('This site does not let WordPress change its files.', 'modus-security'));
        }
        require_once ABSPATH . 'wp-admin/includes/admin.php';
        require_once ABSPATH . 'wp-admin/includes/class-wp-upgrader.php';
        $before = self::installed_version($type, $item);
        if ($before === null) {
            return new WP_Error('not_installed', __('It is not installed on this site.', 'modus-security'));
        }

        // Finish even if the dashboard stops waiting.
        ignore_user_abort(true);
        if (function_exists('set_time_limit')) {
            set_time_limit(300);
        }
        if (!\WP_Upgrader::create_lock(self::LOCK, 10 * MINUTE_IN_SECONDS)) {
            return new WP_Error('busy', __('Another update is running on this site.', 'modus-security'));
        }
        if (!\WP_Upgrader::create_lock('auto_updater', 10 * MINUTE_IN_SECONDS)) {
            \WP_Upgrader::release_lock(self::LOCK);
            return new WP_Error('busy', __('WordPress is installing automatic updates.', 'modus-security'));
        }
        // Plugins sometimes print during an update, which would garble the answer.
        ob_start();
        $result = self::install($type, $item, $before);
        ob_end_clean();
        \WP_Upgrader::release_lock('auto_updater');
        \WP_Upgrader::release_lock(self::LOCK);

        $failed = is_wp_error($result);
        Logger::log('remote_update', array(
            'result' => $failed ? 'fail' : 'success',
            'detail' => $item . ' ' . $before . ': ' . ($failed ? $result->get_error_message() : 'updated to ' . $result['version']),
        ));
        return $result;
    }

    private static function install($type, $item, $before) {
        Update_Checker::run();
        $offers = get_site_transient($type === 'plugin' ? 'update_plugins' : 'update_themes');
        $offer  = isset($offers->response[$item]) ? (array) $offers->response[$item] : array();
        if (empty($offer['new_version']) || !version_compare($offer['new_version'], $before, '>')) {
            return new WP_Error('not_offered', __('WordPress does not offer an update for it on this site.', 'modus-security'));
        }
        if (empty($offer['package'])) {
            return new WP_Error('no_package', __('Its maker offers the update but no download. The licence may have expired or not be entered.', 'modus-security'));
        }

        $health   = self::health();
        $skin     = new \Automatic_Upgrader_Skin();
        $upgrader = $type === 'plugin' ? new \Plugin_Upgrader($skin) : new \Theme_Upgrader($skin);
        // The bulk method leaves an active plugin active.
        $results = $upgrader->bulk_upgrade(array($item));
        $result  = is_array($results) && isset($results[$item]) ? $results[$item] : false;
        if (is_wp_error($result)) {
            return $result;
        }
        $after = self::installed_version($type, $item);
        if (!$result || $after === null || !version_compare($after, $before, '>')) {
            $messages = array_filter((array) $skin->get_upgrade_messages());
            return new WP_Error('failed', $messages ? wp_strip_all_tags(end($messages)) : __('WordPress could not install it.', 'modus-security'));
        }

        // PHP can keep running the old files for a couple of seconds.
        sleep(3);
        if (self::is_broken($health)) {
            return self::undo($upgrader, $type, $item, $before);
        }
        return array('version' => $after, 'checked' => in_array(true, $health, true));
    }

    /** Put the previous version back after an update that stops the site from loading. */
    private static function undo($upgrader, $type, $item, $before) {
        $folder = $type === 'plugin' ? dirname($item) : $item;
        // WordPress 6.6 and later keep the old version until the request ends.
        if ($folder !== '.' && version_compare(get_bloginfo('version'), '6.6', '>=')) {
            $upgrader->restore_temp_backup(array(array(
                'slug' => $folder,
                'src'  => $type === 'plugin' ? WP_PLUGIN_DIR : get_theme_root($item),
                'dir'  => $type === 'plugin' ? 'plugins' : 'themes',
            )));
        }
        if (self::installed_version($type, $item) === $before) {
            /* translators: %s: version number */
            return new WP_Error('undone', sprintf(__('The new version stopped the site from loading, so %s was put back.', 'modus-security'), $before));
        }
        return new WP_Error('broken', __('The new version stopped the site from loading, and the old one could not be put back.', 'modus-security'));
    }

    /** @return string|null */
    private static function installed_version($type, $item) {
        if ($type === 'plugin') {
            wp_clean_plugins_cache(false);
            $plugins = get_plugins();
            return isset($plugins[$item]) ? $plugins[$item]['Version'] : null;
        }
        if ($type !== 'theme') {
            return null;
        }
        wp_clean_themes_cache(false);
        $themes = wp_get_themes();
        return isset($themes[$item]) ? $themes[$item]->get('Version') : null;
    }

    /** Does the site load? One public page and one admin page: true, false, or null if it cannot be tested. */
    public static function health() {
        $health = array();
        foreach (array(home_url('/'), self::endpoint()) as $url) {
            $response = wp_remote_get(add_query_arg('modus_check', wp_generate_password(12, false), $url), array(
                'timeout'     => 20,
                'redirection' => 2,
                'sslverify'   => false,
                'headers'     => array('Cache-Control' => 'no-cache'),
            ));
            $health[] = is_wp_error($response) ? null : wp_remote_retrieve_response_code($response) < 500;
        }
        return $health;
    }

    /** Only a page that loaded before and fails twice now counts. */
    public static function is_broken(array $before) {
        foreach (array(0, 3) as $wait) {
            sleep($wait);
            $broken = false;
            foreach (self::health() as $page => $loads) {
                $broken = $broken || ($before[$page] === true && $loads === false);
            }
            if (!$broken) {
                return false;
            }
        }
        return true;
    }
}
