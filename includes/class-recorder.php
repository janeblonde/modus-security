<?php
namespace ModusSecurity;

use WP_Error;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * Keeps access and error logs for the site and sends them to the WP Sitters
 * dashboard every few minutes. Off until an administrator switches it on.
 *
 * PHP's auto_prepend_file setting runs recorder-file.php before every PHP file,
 * so requests that never reach WordPress are noted too. That setting makes
 * every page fail if the file is missing, so:
 * - the file is kept outside the plugin's folder, which updates replace
 * - switching off empties the file instead of deleting it
 * - everything is tried in a temporary folder before the site itself uses it
 */
class Recorder {

    const OPTION    = 'modus_security_recorder';
    const ENDPOINT  = 'https://wpsitters.com/dashboard/logs.php';
    const CRON_HOOK = 'modus_security_send_logs';
    const LOCK      = 'modus_security_send_logs';
    const MARK      = 'Modus Security recorder';
    const BATCH     = 1500000;
    const MAX_FILES = 5;

    public static function init() {
        add_filter('cron_schedules', array(__CLASS__, 'schedules'));
        add_action(self::CRON_HOOK, array(__CLASS__, 'run'));
        $wanted = self::is_on() && is_main_site();
        $next   = wp_next_scheduled(self::CRON_HOOK);
        if ($wanted && !$next) {
            wp_schedule_event(time() + 5 * MINUTE_IN_SECONDS, 'modus_security_five', self::CRON_HOOK);
        } elseif (!$wanted && $next) {
            self::unschedule();
        }
    }

    public static function schedules($schedules) {
        $schedules['modus_security_five'] = array('interval' => 5 * MINUTE_IN_SECONDS, 'display' => __('Every 5 minutes', 'modus-security'));
        return $schedules;
    }

    public static function unschedule() {
        wp_clear_scheduled_hook(self::CRON_HOOK);
    }

    /** @return array on, rule (htaccess or user_ini), log (random part of its name), offsets, last_ok, error. */
    private static function state() {
        $state = get_option(self::OPTION, array());
        return array_merge(array('on' => false, 'rule' => '', 'log' => '', 'offsets' => array(), 'last_ok' => 0, 'error' => ''), is_array($state) ? $state : array());
    }

    private static function save(array $state) {
        update_option(self::OPTION, $state, false);
    }

    public static function is_on() {
        return self::state()['on'];
    }

    /** What the settings page and the dashboard show. */
    public static function status() {
        $state = self::state();
        $value = 'off';
        if ($state['on']) {
            $value = self::has_rule(self::rule_file($state['rule'])) && is_file(self::file()) ? 'on' : 'missing';
        }
        return array('state' => $value, 'last_ok' => $state['last_ok'], 'error' => $state['error'], 'waiting' => $state['on'] ? count(self::finished_logs()) : 0);
    }

    private static function folder() {
        return wp_normalize_path(WP_CONTENT_DIR) . '/modus-recorder';
    }

    /** The file PHP runs. */
    public static function file() {
        return self::folder() . '/recorder.php';
    }

    /* ---- On and off ---- */

    /** @return true|WP_Error */
    public static function switch_on() {
        if (!Monitor::is_connected()) {
            return new WP_Error('modus_recorder', __('Connect this site to the dashboard first, because that is where the logs are kept.', 'modus-security'));
        }
        if (!is_main_site()) {
            return new WP_Error('modus_recorder', __('Switch this on from the main site of the network.', 'modus-security'));
        }
        if (function_exists('set_time_limit')) {
            set_time_limit(180);
        }
        $state        = self::state();
        $state['log'] = preg_match('/^[0-9a-f]{32}$/D', $state['log']) ? $state['log'] : md5(wp_generate_password(64, true, true));

        // First see how this server runs PHP, which cannot be told from the command line or a cron job.
        $plain = self::probe('', false);
        if (is_wp_error($plain)) {
            return $plain;
        }
        if ($plain['prepend'] !== '' && wp_normalize_path($plain['prepend']) !== self::file()) {
            return new WP_Error('modus_recorder', __('Nothing was changed. Another tool, such as the Wordfence firewall, already uses the PHP setting that this needs.', 'modus-security'));
        }
        $rules = array('apache2handler' => array('htaccess'), 'litespeed' => array('htaccess', 'user_ini'), 'cgi-fcgi' => array('user_ini'), 'fpm-fcgi' => array('user_ini'));
        $rules = isset($rules[$plain['sapi']]) ? $rules[$plain['sapi']] : array();

        if (!self::write_recorder($state['log'])) {
            return new WP_Error('modus_recorder', __('WordPress is not allowed to write to wp-content, so nothing was changed.', 'modus-security'));
        }
        // Try it in a folder of its own, away from the site.
        $rule = '';
        foreach ($rules as $candidate) {
            $tried = self::probe($candidate, false);
            if (!is_wp_error($tried) && $tried['recorder'] === MODUS_SECURITY_VERSION && self::is_noted($state['log'], $tried['folder'])) {
                $rule = $candidate;
                break;
            }
        }
        if ($rule === '') {
            self::give_up($state['log']);
            return new WP_Error('modus_recorder', __('Nothing was changed. This server does not let a site record its own requests. Ask the host for its access and error logs instead.', 'modus-security'));
        }

        $file   = self::rule_file($rule);
        $before = is_file($file) ? file_get_contents($file) : null;
        $health = Remote::health();
        // A new folder shows the effect at once, while PHP can take five minutes to notice a change elsewhere.
        $loads = self::probe('', true);
        if ($before === false || !self::write($file, self::rule($rule) . self::without_rule((string) $before))) {
            self::restore($file, $before);
            self::give_up($state['log']);
            return new WP_Error('modus_recorder', __('WordPress is not allowed to change its own folder, so nothing was changed.', 'modus-security'));
        }
        $after = self::probe('', !is_wp_error($loads));
        if (is_wp_error($after) || $after['recorder'] !== MODUS_SECURITY_VERSION || Remote::is_broken($health)) {
            self::restore($file, $before);
            self::give_up($state['log']);
            return new WP_Error('modus_recorder', __('Nothing was changed. The site did not load properly with the recorder, so it was taken out again.', 'modus-security'));
        }

        $state['on']    = true;
        $state['rule']  = $rule;
        $state['error'] = '';
        self::save($state);
        self::init();
        return true;
    }

    /** Stop recording. Logs that have not been sent are sent first, if possible. */
    public static function switch_off($remember = false) {
        $state = self::state();
        if (!$state['on']) {
            return true;
        }
        $file = self::rule_file($state['rule']);
        $ok   = !self::has_rule($file);
        if (!$ok) {
            $rest = self::without_rule((string) file_get_contents($file));
            $ok   = trim($rest) === '' ? @unlink($file) : self::write($file, $rest);
        }
        // PHP may look for the file for another five minutes, so it has to stay.
        self::stub();
        self::run();
        self::unschedule();
        foreach (array_merge(glob(self::folder() . '/log-*.php') ?: array(), self::finished_logs()) as $log) {
            @unlink($log);
        }
        if (!$remember) {
            $state = array('last_ok' => self::state()['last_ok']);
        }
        self::save(array('on' => $remember, 'offsets' => array()) + $state);
        return $ok ? true : new WP_Error('modus_recorder', sprintf(
            /* translators: %s: file name */
            __('Recording has stopped, but WordPress is not allowed to change %s. Remove the "Modus Security recorder" lines from it.', 'modus-security'),
            basename($file)
        ));
    }

    public static function on_deactivate() {
        self::switch_off(true);
    }

    public static function on_activate() {
        if (self::is_on() && is_wp_error(self::switch_on())) {
            self::save(array('on' => false) + self::state());
        }
    }

    /* ---- Files ---- */

    private static function write($file, $content) {
        // Another request must never see half a file.
        $temporary = $file . '.' . strtolower(wp_generate_password(8, false)) . '.tmp';
        if (@file_put_contents($temporary, $content) !== strlen($content)) {
            @unlink($temporary);
            return false;
        }
        @chmod($temporary, is_file($file) ? fileperms($file) & 0777 : 0644);
        if (!@rename($temporary, $file)) {
            @unlink($temporary);
            return false;
        }
        if (function_exists('opcache_invalidate')) {
            @opcache_invalidate($file, true);
        }
        return true;
    }

    private static function restore($file, $before) {
        if (is_string($before)) {
            self::write($file, $before);
        } elseif ($before === null && is_file($file)) {
            unlink($file);
        }
    }

    private static function recorder_code($log) {
        $quote = function ($text) {
            return str_replace(array('\\', "'"), array('\\\\', "\\'"), $text);
        };
        return strtr((string) file_get_contents(__DIR__ . '/recorder-file.php'), array(
            '%VERSION%' => MODUS_SECURITY_VERSION,
            '%LOG%'     => $quote(self::folder() . '/log-' . $log . '.php'),
            '%ROOT%'    => $quote(trailingslashit(wp_normalize_path(ABSPATH))),
        ));
    }

    private static function write_recorder($log) {
        if (!wp_mkdir_p(self::folder())) {
            return false;
        }
        self::write(self::folder() . '/index.php', "<?php\n// Silence is golden.\n");
        self::write(self::folder() . '/.htaccess', "<IfModule mod_authz_core.c>\nRequire all denied\n</IfModule>\n<IfModule !mod_authz_core.c>\nOrder allow,deny\nDeny from all\n</IfModule>\n");
        self::write(self::folder() . '/on', "on\n");
        $code = self::recorder_code($log);
        return (is_file(self::file()) && file_get_contents(self::file()) === $code) || self::write(self::file(), $code);
    }

    /** Leave nothing recording after a failed attempt. A repair that fails keeps the logs it already had. */
    private static function give_up($log) {
        self::stub();
        if (!self::is_on()) {
            @unlink(self::folder() . '/log-' . $log . '.php');
        }
    }

    private static function stub() {
        @unlink(self::folder() . '/on');
        if (is_file(self::file())) {
            self::write(self::file(), "<?php\n// The Modus Security recorder is switched off. This folder can be deleted ten minutes after that.\n");
        }
    }

    /* ---- The PHP setting ---- */

    private static function rule_file($rule) {
        return ABSPATH . ($rule === 'user_ini' ? '.user.ini' : '.htaccess');
    }

    private static function rule($rule) {
        $path = '"' . self::file() . '"';
        if ($rule === 'user_ini') {
            return '; BEGIN ' . self::MARK . "\nauto_prepend_file = $path\n; END " . self::MARK . "\n";
        }
        $lines = '# BEGIN ' . self::MARK . "\n";
        foreach (array('mod_php.c', 'mod_php7.c', 'LiteSpeed') as $module) {
            $lines .= "<IfModule $module>\nphp_value auto_prepend_file $path\n</IfModule>\n";
        }
        return $lines . '# END ' . self::MARK . "\n";
    }

    private static function has_rule($file) {
        return is_file($file) && strpos((string) file_get_contents($file), 'BEGIN ' . self::MARK) !== false;
    }

    private static function without_rule($content) {
        return preg_replace('/^[#;] BEGIN ' . self::MARK . '$.*?^[#;] END ' . self::MARK . '$\R?/ms', '', $content);
    }

    /**
     * Run PHP over the web in a new folder beside WordPress, then remove it.
     *
     * @param string $rule      Rule to put in that folder, or '' to use what the site has.
     * @param bool   $wordpress Load WordPress there as well.
     * @return array|WP_Error sapi, prepend, recorder (its version, or '') and folder.
     */
    private static function probe($rule, $wordpress) {
        $name   = 'modus-check-' . strtolower(wp_generate_password(16, false));
        $folder = ABSPATH . $name;
        $failed = new WP_Error('modus_recorder', __('Nothing was changed. This site could not run a test file of its own, so there was no safe way to check that recording works.', 'modus-security'));
        if (!@mkdir($folder)) {
            return new WP_Error('modus_recorder', __('WordPress is not allowed to change its own folder, so nothing was changed.', 'modus-security'));
        }
        $code = "<?php\n" . ($wordpress ? "require dirname(__DIR__) . '/wp-load.php';\n" : '')
            . "echo '{$name}' . json_encode(array('sapi' => PHP_SAPI, 'prepend' => (string) ini_get('auto_prepend_file'), 'recorder' => defined('MODUS_RECORDER') ? MODUS_RECORDER : ''));\n";
        file_put_contents($folder . '/check.php', $code);
        if ($rule !== '') {
            file_put_contents($folder . '/' . basename(self::rule_file($rule)), self::rule($rule));
        }
        $response = wp_remote_get(site_url('/' . $name . '/check.php'), array(
            'timeout'     => 20,
            'redirection' => 0,
            'sslverify'   => apply_filters('https_local_ssl_verify', false),
            'headers'     => array('Cache-Control' => 'no-cache'),
        ));
        foreach (array('check.php', '.htaccess', '.user.ini') as $file) {
            if (is_file("$folder/$file")) {
                unlink("$folder/$file");
            }
        }
        rmdir($folder);
        $parts = explode($name, is_wp_error($response) ? '' : wp_remote_retrieve_body($response), 2);
        $reply = isset($parts[1]) ? json_decode($parts[1], true) : null;
        return is_array($reply) && isset($reply['sapi'], $reply['prepend'], $reply['recorder']) ? $reply + array('folder' => $name) : $failed;
    }

    /** Did the recorder write down the request for this folder? */
    private static function is_noted($log, $folder) {
        $file = self::folder() . '/log-' . $log . '.php';
        for ($i = 0; $i < 5; $i++) {
            if (is_file($file) && strpos((string) file_get_contents($file, false, null, max(0, filesize($file) - 200000)), $folder) !== false) {
                return true;
            }
            usleep(200000);
            clearstatcache();
        }
        return false;
    }

    /* ---- Sending ---- */

    private static function finished_logs() {
        $files = glob(self::folder() . '/out-*.php') ?: array();
        sort($files);
        return $files;
    }

    /** Send the logs in the background, so that the dashboard does not have to wait. */
    public static function run_soon() {
        if (self::is_on()) {
            wp_schedule_single_event(time(), self::CRON_HOOK, array('soon'));
            spawn_cron();
        }
    }

    /** Send what has been recorded. Runs every five minutes, and after the dashboard asks for a report. */
    public static function run() {
        $state = self::state();
        if (!$state['on'] || !Monitor::is_connected()) {
            return;
        }
        require_once ABSPATH . 'wp-admin/includes/class-wp-upgrader.php';
        if (!\WP_Upgrader::create_lock(self::LOCK, 5 * MINUTE_IN_SECONDS)) {
            return;
        }
        // Keep the recorder the same as this version's, unless it is being switched off.
        if (self::has_rule(self::rule_file($state['rule']))) {
            self::write_recorder($state['log']);
        }

        $log = self::folder() . '/log-' . $state['log'] . '.php';
        clearstatcache();
        if (is_file($log) && count(self::finished_logs()) < self::MAX_FILES) {
            rename($log, self::folder() . '/out-' . time() . '-' . strtolower(wp_generate_password(24, false)) . '.php');
            // A request may still be writing its last line.
            sleep(1);
        }
        $deadline = time() + 25;
        foreach (self::finished_logs() as $file) {
            $name   = basename($file);
            $offset = isset($state['offsets'][$name]) ? $state['offsets'][$name] : 0;
            $result = true;
            while ($result === true && $offset < filesize($file) && time() < $deadline) {
                $handle = fopen($file, 'rb');
                fseek($handle, $offset);
                $lines = (string) fread($handle, self::BATCH);
                // Send whole lines only.
                $lines .= feof($handle) ? '' : (string) fgets($handle);
                fclose($handle);
                $result = self::send($lines);
                if ($result === true) {
                    $offset                   += strlen($lines);
                    $state['offsets'][$name] = $offset;
                    $state['last_ok']        = time();
                    self::save($state);
                }
            }
            $state['error'] = $result === true ? '' : $result->get_error_message();
            if ($result !== true || $offset < filesize($file)) {
                break;
            }
            unlink($file);
            unset($state['offsets'][$name]);
        }
        self::save($state);
        \WP_Upgrader::release_lock(self::LOCK);
    }

    /** @return true|WP_Error */
    private static function send($lines) {
        $response = wp_remote_post(apply_filters('modus_security_logs_endpoint', self::ENDPOINT), array(
            'timeout'     => 20,
            'redirection' => 0,
            'user-agent'  => 'modus-security/' . MODUS_SECURITY_VERSION,
            'headers'     => array('Content-Type' => 'application/gzip', 'X-Modus-Site' => home_url('/')) + Monitor::headers(),
            'body'        => gzencode($lines),
        ));
        $reply = json_decode(wp_remote_retrieve_body($response), true);
        if (wp_remote_retrieve_response_code($response) === 200 && !empty($reply['ok'])) {
            return true;
        }
        /* translators: %s: technical reason */
        return new WP_Error('modus_recorder', sprintf(__('The last logs could not be sent, and will be tried again: %s', 'modus-security'), is_wp_error($response) ? $response->get_error_message() : wp_remote_retrieve_response_code($response)));
    }
}
