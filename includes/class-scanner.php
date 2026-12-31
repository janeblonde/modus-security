<?php
namespace ModusSecurity;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * Looks for signs of a hack in the site's files, daily and when asked. It only
 * reads: it never changes or deletes a file, and only the code of a file it
 * reports can be asked for, by the dashboard.
 *
 * - WordPress itself and plugins from WordPress.org are compared with the
 *   fingerprints WordPress.org publishes.
 * - Paid plugins, themes, must-use plugins and wp-config.php have none, so they
 *   are compared with how they were at the last scan. A new version is accepted.
 * - PHP in uploads is always reported, unless it does nothing.
 * - PHP that is not confirmed by a fingerprint is searched for code that hacks use.
 *
 * The work is done in short steps, so it cannot time out on a slow server.
 */
class Scanner {

    const OPTION       = 'modus_security_scan';
    const OPTION_STATE = 'modus_security_scan_state';
    const OPTION_TABLE = 'modus_security_scan_table';
    const CRON_HOOK    = 'modus_security_scan';
    const STEP_HOOK    = 'modus_security_scan_step';
    const LOCK         = 'modus_security_scan';
    const STEP_SECONDS = 20;
    const VIEW_SIZE    = 200000;
    const MAX_FOUND    = 200;
    const MAX_READ     = 1048576;
    const ADDED_DAYS   = 30;

    /** Often deleted or edited on purpose, and none of them can run code unnoticed. */
    const OPTIONAL_CORE = array('readme.html', 'license.txt', 'wp-config-sample.php', 'wp-admin/install.php', 'wp-admin/upgrade.php');

    private static $sums = array();

    public static function init() {
        add_action(self::CRON_HOOK, array(__CLASS__, 'run'));
        add_action(self::STEP_HOOK, array(__CLASS__, 'run'));
        $wanted = self::is_on();
        $next   = wp_next_scheduled(self::CRON_HOOK);
        if ($wanted && !$next) {
            wp_schedule_event(time() + 5 * MINUTE_IN_SECONDS, 'daily', self::CRON_HOOK);
        } elseif (!$wanted && $next) {
            self::unschedule();
        }
    }

    public static function unschedule() {
        wp_clear_scheduled_hook(self::CRON_HOOK);
        wp_clear_scheduled_hook(self::STEP_HOOK);
    }

    public static function is_on() {
        return Settings::get('file_scan') && is_main_site();
    }

    private static function table() {
        global $wpdb;
        return $wpdb->base_prefix . 'modus_security_files';
    }

    private static function maybe_create_table() {
        global $wpdb;
        if (get_option(self::OPTION_TABLE) === '1') {
            return;
        }
        require_once ABSPATH . 'wp-admin/includes/upgrade.php';
        dbDelta('CREATE TABLE ' . self::table() . " (
            id char(32) NOT NULL,
            hash char(32) NOT NULL,
            PRIMARY KEY  (id)
        ) {$wpdb->get_charset_collate()};");
        update_option(self::OPTION_TABLE, '1', false);
    }

    /** @return array time: when the last scan finished, or 0. found, total, files, core, unreached: its results. units: what was installed then. */
    public static function results() {
        $results = get_option(self::OPTION, array());
        return array_merge(array('time' => 0, 'found' => array(), 'total' => 0, 'files' => 0, 'core' => false, 'unreached' => array(), 'units' => null), is_array($results) ? $results : array());
    }

    public static function is_running() {
        return is_array(get_option(self::OPTION_STATE));
    }

    /** What the dashboard is told. Names and reasons only. It can ask for the code of one of these files with view(). */
    public static function summary() {
        if (!self::is_on()) {
            return array('on' => false);
        }
        $results = self::results();
        unset($results['units']);
        return array('on' => true, 'running' => self::is_running()) + $results;
    }

    public static function run() {
        if (self::is_on()) {
            self::step();
        }
    }

    /**
     * Scan for a few seconds, starting a new scan if none is under way.
     *
     * @return bool|null Whether the scan is finished, or null if another request is scanning.
     */
    public static function step($seconds = self::STEP_SECONDS) {
        require_once ABSPATH . 'wp-admin/includes/admin.php';
        require_once ABSPATH . 'wp-admin/includes/class-wp-upgrader.php';
        if (!\WP_Upgrader::create_lock(self::LOCK, 5 * MINUTE_IN_SECONDS)) {
            return null;
        }
        ignore_user_abort(true);
        if (function_exists('set_time_limit')) {
            set_time_limit(120);
        }
        $deadline = microtime(true) + $seconds;
        self::maybe_create_table();

        // The last step may have been interrupted, so do not trust an old copy.
        wp_cache_delete(self::OPTION_STATE, 'options');
        $state = get_option(self::OPTION_STATE);
        if (!is_array($state) || $state['started'] < time() - 2 * DAY_IN_SECONDS || $state['installed'] !== self::installed()) {
            // Also starts again if something was updated half way through.
            $state = self::begin();
        }
        // A file that stops PHP would stop every later step too. Move past it.
        if ($state['tries'] >= 3) {
            $state['tries'] = 0;
            $state['skipped']++;
            if ($state['core_next'] !== null) {
                $state['core_next'] += 200;
            } else {
                array_pop($state['folders']);
                $state['offset'] = 0;
            }
        }
        $state['tries']++;
        update_option(self::OPTION_STATE, $state, false);

        // If this step is cut short, the next page view after this carries on.
        wp_clear_scheduled_hook(self::STEP_HOOK);
        wp_schedule_single_event(time() + 2 * MINUTE_IN_SECONDS, self::STEP_HOOK);

        $done = self::work($state, $deadline);
        if ($done) {
            self::finish($state);
            wp_clear_scheduled_hook(self::STEP_HOOK);
        } else {
            $state['tries'] = 0;
            update_option(self::OPTION_STATE, $state, false);
        }
        \WP_Upgrader::release_lock(self::LOCK);
        return $done;
    }

    /** Changes when WordPress or any plugin or theme is updated. */
    private static function installed() {
        global $wp_version;
        wp_clean_plugins_cache(false);
        $themes = array();
        foreach (wp_get_themes() as $slug => $theme) {
            $themes[$slug] = $theme->get('Version');
        }
        return md5(wp_json_encode(array($wp_version, wp_list_pluck(get_plugins(), 'Version'), $themes)));
    }

    private static function begin() {
        $places  = self::places();
        $results = self::results();
        $folders = array(array($places['root'], 'root', ''));
        foreach (array('content', 'plugins', 'mu', 'themes', 'uploads') as $place) {
            // Usually all inside wp-content, which finds them as it goes.
            if ($place === 'content' || strpos($places[$place], $places['content'] . '/') !== 0) {
                $folders[] = array($places[$place], $place, $place === 'mu' ? 'mu-plugins' : '');
            }
        }
        return array(
            'started'   => time(),
            'installed' => self::installed(),
            'known'     => $results['units'],
            'units'     => array(),
            'folders'   => $folders,
            'offset'    => 0,
            'core_next' => 0,
            'core'      => false,
            'found'     => array(),
            'total'     => 0,
            'files'     => 0,
            'skipped'   => 0,
            'unreached' => array(),
            'tries'     => 0,
        );
    }

    /** The folders that matter, without a slash at the end. */
    private static function places() {
        $uploads = wp_upload_dir(null, false);
        return array_map(function ($path) {
            return untrailingslashit(wp_normalize_path($path));
        }, array(
            'root'    => ABSPATH,
            'content' => WP_CONTENT_DIR,
            'plugins' => WP_PLUGIN_DIR,
            'mu'      => WPMU_PLUGIN_DIR,
            'themes'  => get_theme_root(),
            'uploads' => $uploads['basedir'],
        ));
    }

    /** @return bool Whether everything has been looked at. */
    private static function work(array &$state, $deadline) {
        $core = self::core_sums();
        if ($state['core_next'] !== null) {
            if ($core) {
                $names = array_keys($core);
                for ($count = count($names); $state['core_next'] < $count; $state['core_next']++) {
                    if ($state['core_next'] % 50 === 0 && microtime(true) > $deadline) {
                        return false;
                    }
                    self::check_core_file($state, $names[$state['core_next']], $core);
                }
                $state['core'] = true;
            }
            $state['core_next'] = null;
        }

        $places = self::places();
        while ($state['folders']) {
            list($folder, $type, $unit) = end($state['folders']);
            $names = @scandir($folder);
            $names = $names === false ? array() : array_values(array_diff($names, array('.', '..')));
            $known = $type === 'tracked' || $type === 'mu' || $type === 'root' || $type === 'content' || $type === 'plugins' ? self::known_files($folder, $names) : array();
            $found = array();
            for ($count = count($names); $state['offset'] < $count; $state['offset']++) {
                if (microtime(true) > $deadline) {
                    self::remember($found);
                    // Folders found so far wait underneath, so this one is finished first.
                    return false;
                }
                $path = $folder . '/' . $names[$state['offset']];
                if (is_dir($path)) {
                    $next = self::folder($state, $path, $type, $unit, $places);
                    if ($next) {
                        array_splice($state['folders'], -1, 0, array($next));
                    }
                } elseif (is_file($path) && !is_link($path)) {
                    self::check_file($state, $path, $type, $unit, $core, $known, $found);
                }
            }
            self::remember($found);
            array_pop($state['folders']);
            $state['offset'] = 0;
        }
        return true;
    }

    /** Decide how to treat a folder. Returns null for folders that are left alone. */
    private static function folder(array &$state, $path, $type, $unit, array $places) {
        $place = array_search($path, $places, true);
        if ($place === 'root' || $place === 'content') {
            return null;
        }
        if ($place !== false) {
            return array($path, $place, $place === 'mu' ? 'mu-plugins' : '');
        }
        // Following links could go round in circles.
        if (is_link($path)) {
            return null;
        }
        $name = basename($path);
        if ($type === 'root') {
            // Other folders beside WordPress may belong to something else.
            return in_array($name, array('wp-admin', 'wp-includes'), true) ? array($path, 'core', '') : null;
        }
        if ($type === 'content') {
            return array($path, 'other', '');
        }
        if ($type === 'mu') {
            return array($path, 'tracked', 'mu-plugins');
        }
        if ($type === 'themes') {
            $theme = wp_get_theme($name);
            return array($path, self::track($state, 'themes/' . $name, $theme->exists() ? (string) $theme->get('Version') : '', self::display($path)), 'themes/' . $name);
        }
        if ($type === 'plugins') {
            $unit = 'plugins/' . $name;
            foreach (get_plugins() as $file => $plugin) {
                if (dirname($file) !== $name) {
                    continue;
                }
                $elsewhere = isset($plugin['UpdateURI']) && Monitor::elsewhere($plugin['UpdateURI']);
                $sums      = $elsewhere ? array() : self::plugin_sums($name, $plugin['Version']);
                if ($sums === null) {
                    $state['unreached'][] = $plugin['Name'];
                    $state['units'][$unit] = isset($state['known'][$unit]) ? $state['known'][$unit] : array($plugin['Version'], 0);
                    return array($path, 'other', $unit);
                }
                if (isset($sums[basename($file)])) {
                    $state['units'][$unit] = array($plugin['Version'], 0);
                    return array($path, 'official', $name . '|' . $plugin['Version']);
                }
                return array($path, self::track($state, $unit, $plugin['Version'], self::display($path)), $unit);
            }
            return array($path, self::track($state, $unit, '', self::display($path)), $unit);
        }
        return array($path, $type, $unit);
    }

    /** Note which version of a plugin or theme is being compared, and report one that is new since the last scan. */
    private static function track(array &$state, $unit, $version, $path) {
        $before = isset($state['known'][$unit]) ? $state['known'][$unit] : null;
        $added  = $before ? $before[1] : ($state['known'] === null ? 0 : time());
        $state['units'][$unit] = array($version, $added);
        if ($added > time() - self::ADDED_DAYS * DAY_IN_SECONDS) {
            self::add($state, 'added', $path . '/', '', $version, $added);
        }
        return 'tracked';
    }

    /** Should the files be accepted as they are? Yes on the first scan, and after a new install or version. */
    private static function is_fresh(array $state, $unit) {
        if ($state['known'] === null) {
            return true;
        }
        if (!isset($state['units'][$unit])) {
            return false;
        }
        return !isset($state['known'][$unit]) || $state['known'][$unit][0] !== $state['units'][$unit][0];
    }

    /* ---- One file ---- */

    private static function check_core_file(array &$state, $name, array $core) {
        if (strpos($name, 'wp-content/') === 0 || in_array($name, self::OPTIONAL_CORE, true)) {
            return;
        }
        $path = wp_normalize_path(ABSPATH) . $name;
        $state['files']++;
        if (!is_file($path)) {
            self::add($state, 'core_missing', $name);
        } elseif (is_readable($path) && !hash_equals($core[$name], (string) md5_file($path))) {
            self::add($state, 'core_changed', $name, self::is_php($name) ? self::suspicious($path) : '', md5_file($path), filemtime($path));
        }
    }

    private static function check_file(array &$state, $path, $type, $unit, $core, array $known, array &$found) {
        $name = strtolower(basename($path));
        $php  = self::is_php($name);
        $js   = substr($name, -3) === '.js';
        $rule = in_array($name, array('.htaccess', '.user.ini', 'php.ini'), true);
        $icon = substr($name, -4) === '.ico';
        if (!$php && !$js && !$rule && !$icon) {
            return;
        }
        $state['files']++;
        $shown = self::display($path);
        $time  = (int) @filemtime($path);
        if (!is_readable($path)) {
            return;
        }
        if ($rule) {
            $reason = self::suspicious_rules((string) file_get_contents($path, false, null, 0, self::MAX_READ), $type === 'uploads');
            if ($reason !== '') {
                self::add($state, 'code', $shown, $reason, md5_file($path), $time);
            }
            return;
        }
        if ($icon) {
            if (stripos((string) file_get_contents($path, false, null, 0, self::MAX_READ), '<?php') !== false) {
                self::add($state, 'code', $shown, 'image', md5_file($path), $time);
            }
            return;
        }

        if ($type === 'root' || $type === 'core') {
            $relative = $type === 'root' ? basename($path) : substr($path, strlen(wp_normalize_path(ABSPATH)));
            // Files that belong to WordPress have been checked already.
            if (!$php || !$core || isset($core[$relative]) || in_array($relative, self::OPTIONAL_CORE, true)) {
                if ($php && !$core && $relative !== 'wp-config.php') {
                    self::add_if_suspicious($state, $path, $shown, $time);
                }
                if ($relative !== 'wp-config.php') {
                    return;
                }
            }
            if ($relative !== 'wp-config.php') {
                if (!self::is_inert($path)) {
                    self::add($state, $type === 'core' ? 'core_extra' : 'root_extra', $shown, self::suspicious($path), md5_file($path), $time);
                }
                return;
            }
            $unit = 'wp-config';
            $type = 'tracked';
        }

        if ($type === 'uploads') {
            if ($php && !self::is_inert($path)) {
                self::add($state, 'uploads_php', $shown, self::suspicious($path), md5_file($path), $time);
            }
            return;
        }

        if ($type === 'official') {
            list($slug, $version) = explode('|', $unit, 2);
            $sums     = (array) self::plugin_sums($slug, $version);
            $relative = substr($path, strlen(untrailingslashit(wp_normalize_path(WP_PLUGIN_DIR)) . '/' . $slug . '/'));
            if (!$sums) {
                self::add_if_suspicious($state, $path, $shown, $time);
            } elseif (isset($sums[$relative])) {
                $hash = md5_file($path);
                if (!in_array($hash, $sums[$relative], true)) {
                    self::add($state, 'plugin_changed', $shown, $php ? self::suspicious($path) : '', $hash, $time);
                }
            } elseif ($php && !self::is_inert($path)) {
                self::add($state, 'plugin_extra', $shown, self::suspicious($path), md5_file($path), $time);
            }
            return;
        }

        if ($type === 'other') {
            if ($php) {
                self::add_if_suspicious($state, $path, $shown, $time);
            }
            return;
        }

        // Everything else is compared with the last scan.
        if ($type === 'plugins') {
            // A plugin that is a single file.
            $plugins = get_plugins();
            $file    = basename($path);
            $unit    = 'plugins/' . $file;
            if ($file !== 'index.php' && $php) {
                self::track($state, $unit, isset($plugins[$file]) ? $plugins[$file]['Version'] : '', $shown);
            }
        }
        $id     = md5($shown);
        $hash   = md5_file($path);
        $before = isset($known[$id]) ? $known[$id] : null;
        $fresh  = self::is_fresh($state, $unit === '' ? 'content' : $unit);
        $reason = $php ? self::suspicious($path) : '';
        if ($before === $hash) {
            $kind = '';
        } elseif ($fresh || ($before === null && (!$php || self::is_inert($path)))) {
            $kind       = '';
            $found[$id] = $hash;
        } else {
            $kind = $before === null ? 'new' : 'changed';
        }
        if ($kind === '' && $reason !== '') {
            $kind = 'code';
        }
        if ($kind === '' && $type === 'mu' && $php && $name !== 'index.php' && !self::is_inert($path) && get_plugin_data($path, false, false)['Name'] === '') {
            $kind = 'unnamed';
        }
        if ($kind !== '') {
            self::add($state, $kind, $shown, $reason, $hash, $time);
        }
    }

    private static function add_if_suspicious(array &$state, $path, $shown, $time) {
        // Logs kept in PHP files can quote an attack without being one.
        $reason = self::is_php(basename($path)) && !self::is_inert($path) ? self::suspicious($path) : '';
        if ($reason !== '') {
            self::add($state, 'code', $shown, $reason, md5_file($path), $time);
        }
    }

    private static function add(array &$state, $kind, $path, $reason = '', $hash = '', $time = 0) {
        $state['total']++;
        if (count($state['found']) < 5 * self::MAX_FOUND) {
            $state['found'][] = array('kind' => $kind, 'path' => $path, 'reason' => $reason, 'hash' => (string) $hash, 'time' => (int) $time);
        }
    }

    /** Files at least this serious point to a hack. The rest may have an ordinary reason. */
    public static function is_serious(array $item) {
        return $item['reason'] !== '' || in_array($item['kind'], array('core_changed', 'core_extra', 'plugin_changed', 'uploads_php', 'root_extra', 'unnamed'), true);
    }

    private static function finish(array $state) {
        $before = self::results();
        usort($state['found'], function ($a, $b) {
            return array(self::is_serious($b), $a['path']) <=> array(self::is_serious($a), $b['path']);
        });
        $results = array(
            'time'      => time(),
            'found'     => array_slice($state['found'], 0, self::MAX_FOUND),
            'total'     => $state['total'],
            'files'     => $state['files'],
            'core'      => $state['core'],
            'skipped'   => $state['skipped'],
            'unreached' => $state['unreached'],
            'units'     => $state['units'],
        );
        update_option(self::OPTION, $results, false);
        delete_option(self::OPTION_STATE);

        $id  = function ($item) {
            return $item['kind'] . '|' . $item['path'] . '|' . $item['hash'];
        };
        $new = array_diff(array_map($id, $results['found']), array_map($id, $before['found']));
        if ($new) {
            // The log also sends a report to the dashboard within a minute or so.
            $first = $results['found'][key($new)];
            Logger::log('file_scan', array(
                'result' => 'fail',
                /* translators: 1: number of files, 2: a file name */
                'detail' => sprintf(_n('%1$d new file to look at: %2$s', '%1$d new files to look at, including %2$s', count($new), 'modus-security'), count($new), $first['path']),
            ));
        }
    }

    /* ---- Remembered files ---- */

    /** @return array Fingerprints from earlier scans, by md5 of the file's name. */
    private static function known_files($folder, array $names) {
        global $wpdb;
        $known = array();
        foreach (array_chunk($names, 500) as $chunk) {
            $ids = array_map(function ($name) use ($folder) {
                return md5(self::display($folder . '/' . $name));
            }, $chunk);
            $rows = $wpdb->get_results($wpdb->prepare('SELECT id, hash FROM ' . self::table() . ' WHERE id IN (' . implode(',', array_fill(0, count($ids), '%s')) . ')', $ids));
            foreach ($rows as $row) {
                $known[$row->id] = $row->hash;
            }
        }
        return $known;
    }

    private static function remember(array $found) {
        global $wpdb;
        foreach (array_chunk($found, 200, true) as $chunk) {
            $values = array();
            foreach ($chunk as $id => $hash) {
                array_push($values, $id, $hash);
            }
            $wpdb->query($wpdb->prepare('REPLACE INTO ' . self::table() . ' (id, hash) VALUES ' . implode(',', array_fill(0, count($chunk), '(%s, %s)')), $values));
        }
    }

    /* ---- Fingerprints from WordPress.org ---- */

    /** @return array md5 by file name. Empty if WordPress.org could not be asked. */
    private static function core_sums() {
        global $wp_version, $wp_local_package;
        $name = 'modus_security_sums_' . md5('core' . $wp_version . $wp_local_package);
        if (!isset(self::$sums[$name])) {
            $sums = get_transient($name);
            if (!is_array($sums)) {
                $sums = get_core_checksums($wp_version, !empty($wp_local_package) ? $wp_local_package : 'en_US');
                $sums = is_array($sums) ? $sums : array();
                if ($sums) {
                    set_transient($name, $sums, HOUR_IN_SECONDS);
                }
            }
            self::$sums[$name] = $sums;
        }
        return self::$sums[$name];
    }

    /** @return array|null Lists of md5 by file name. Empty if it is not on WordPress.org, null if that could not be asked. */
    private static function plugin_sums($slug, $version) {
        $name = 'modus_security_sums_' . md5($slug . '|' . $version);
        if (!array_key_exists($name, self::$sums)) {
            $sums = get_transient($name);
            if (!is_array($sums)) {
                $response = wp_remote_get('https://downloads.wordpress.org/plugin-checksums/' . rawurlencode($slug) . '/' . rawurlencode($version) . '.json', array('timeout' => 15));
                $code     = wp_remote_retrieve_response_code($response);
                $reply    = json_decode(wp_remote_retrieve_body($response), true);
                if ($code !== 404 && ($code !== 200 || empty($reply['files']))) {
                    // Only the plugin in use is kept, as these lists can be long.
                    self::$sums = array_slice(self::$sums, 0, 1, true) + array($name => null);
                    return null;
                }
                $sums = array();
                foreach ($code === 200 ? $reply['files'] : array() as $file => $hashes) {
                    $sums[$file] = isset($hashes['md5']) ? (array) $hashes['md5'] : array();
                }
                set_transient($name, $sums, HOUR_IN_SECONDS);
            }
            self::$sums = array_slice(self::$sums, 0, 1, true) + array($name => $sums);
        }
        return self::$sums[$name];
    }

    /* ---- What a file does ---- */

    /** Also catches names like photo.php.jpg, which some servers run. */
    private static function is_php($name) {
        return (bool) preg_match('/\.(php\d*|phtml|pht|phar)(\.|$)/i', $name);
    }

    /** The name to show: from the WordPress folder if the file is inside it. */
    /**
     * The code of a file that the last scan reported, so that someone can check it from the dashboard.
     * No other file can be asked for.
     *
     * @return array|\WP_Error code (base64, because a firewall may stop a page that quotes an attack), size and hash.
     */
    public static function view($shown) {
        if (!self::is_on() || !in_array($shown, array_column(self::results()['found'], 'path'), true)) {
            return new \WP_Error('not_reported', 'not_reported');
        }
        foreach (array(wp_normalize_path(ABSPATH) . $shown, dirname(wp_normalize_path(WP_CONTENT_DIR)) . '/' . $shown, $shown) as $path) {
            if (!is_file($path)) {
                continue;
            }
            // This one holds the database password.
            if (basename((string) realpath($path)) === 'wp-config.php') {
                return new \WP_Error('private', 'private');
            }
            $code = @file_get_contents($path, false, null, 0, self::VIEW_SIZE);
            return $code === false ? new \WP_Error('unreadable', 'unreadable') : array('code' => base64_encode($code), 'size' => (int) filesize($path), 'hash' => (string) md5_file($path));
        }
        return new \WP_Error('gone', 'gone');
    }

    private static function display($path) {
        $root = wp_normalize_path(ABSPATH);
        if (strpos($path, $root) === 0) {
            return substr($path, strlen($root));
        }
        $content = dirname(wp_normalize_path(WP_CONTENT_DIR)) . '/';
        return strpos($path, $content) === 0 ? substr($path, strlen($content)) : $path;
    }

    /** Does the file contain no code, or stop before doing anything? Plugins often keep logs and blank index files like that. */
    private static function is_inert($path) {
        $code = (string) file_get_contents($path, false, null, 0, self::MAX_READ);
        if (strpos($code, '<?') === false) {
            return true;
        }
        if (!function_exists('token_get_all') || preg_match('/<\?(?!php|xml|=)/i', $code)) {
            return false;
        }
        $first = array();
        foreach (@token_get_all($code) as $token) {
            if (is_array($token) && in_array($token[0], array(T_WHITESPACE, T_COMMENT, T_DOC_COMMENT, T_OPEN_TAG, T_CLOSE_TAG, T_INLINE_HTML), true)) {
                if ($token[0] === T_CLOSE_TAG && $first) {
                    $first[] = ';';
                }
                continue;
            }
            $first[] = $token;
            if (count($first) === 4) {
                break;
            }
        }
        if (!$first) {
            return true;
        }
        if (!is_array($first[0]) || !in_array($first[0][0], array(T_EXIT, T_RETURN, T_HALT_COMPILER), true)) {
            return false;
        }
        $rest = array_slice($first, 1);
        if ($rest && $rest[0] === '(') {
            array_shift($rest);
            if ($rest && is_array($rest[0]) && in_array($rest[0][0], array(T_LNUMBER, T_CONSTANT_ENCAPSED_STRING), true)) {
                array_shift($rest);
            }
            return $rest && $rest[0] === ')';
        }
        return !$rest || $rest[0] === ';';
    }

    /**
     * Look for code that hacks use and ordinary plugins almost never do.
     *
     * @return string Which kind, or '' if none.
     */
    private static function suspicious($path) {
        $size = (int) @filesize($path);
        $code = $size <= self::MAX_READ ? (string) @php_strip_whitespace($path) : '';
        if ($code === '') {
            $code = (string) file_get_contents($path, false, null, 0, self::MAX_READ);
            if ($size > self::MAX_READ) {
                $code .= file_get_contents($path, false, null, max(self::MAX_READ, $size - self::MAX_READ));
            }
        }
        foreach (self::patterns() as $reason => $patterns) {
            foreach ($patterns as $pattern) {
                if (preg_match($pattern, $code)) {
                    return $reason;
                }
            }
        }
        // Code chopped up and reordered so that nobody can read it.
        if (preg_match_all('/\bgoto\s+\w+\s*;/', $code) >= 20 && preg_match('/\\\\(x[0-9a-f]{2}|[0-7]{2,3})/i', $code)) {
            return 'hidden';
        }
        if (preg_match('/(?<![\w>:$])eval\s*\(\s*\$/i', $code) && preg_match('/base64_decode|gzinflate|gzuncompress|str_rot13/i', $code)) {
            return 'hidden';
        }
        // Writes what a visitor sent to a file, then runs that file.
        if (preg_match('/\$_(?:GET|POST|REQUEST|COOKIE)\b/', $code)
            && preg_match('/(?:file_put_contents\s*\(\s*|fopen\s*\(\s*(?=\$\w+\s*,\s*[\'"][waxc]))(\$\w+)\s*,.{0,300}?\b(?:include|require)(?:_once)?[\s(@]*\1\s*\)?\s*;/is', $code)
            && preg_match('/hex2bin|base64_decode|gzinflate|gzuncompress|str_rot13|chr\s*\(\s*\d+\s*\)\s*\.|tempnam/i', $code)) {
            return 'visitor';
        }
        $password = '(?:\$(?:pass|passwd|password|pwd|user_pass)\b|\$_(?:POST|REQUEST)\s*\[\s*[\'"]pwd)';
        $taken    = '(?:(?:base64_encode|bin2hex|urlencode|str_rot13|json_encode)\s*\(\s*|[\'"]\s*\.\s*)' . $password;
        $sent     = '(?<![\w>:$])(?:file_put_contents|fwrite|fputs|error_log|mail|wp_mail|curl_exec|fsockopen|wp_remote_(?:get|post|request))\s*\(';
        // Takes the password at login and puts it in a file or sends it away.
        if (preg_match('/[\'"](?:check_password|authenticate|wp_authenticate|wp_authenticate_user|wp_login|wp_login_failed)[\'"]|\$_(?:POST|REQUEST)\s*\[\s*[\'"]pwd[\'"]/i', $code)
            && preg_match("/(?:$taken.{0,300}?$sent|$sent.{0,300}?$taken)/is", $code)) {
            return 'steals';
        }
        if (stripos($code, 'pre_user_query') !== false && preg_match('/user_login\s*(!=|<>|NOT\s+IN)/i', $code)) {
            return 'hides_user';
        }
        return '';
    }

    private static function patterns() {
        $visitor = '\$_(?:GET|POST|REQUEST|COOKIE)\b';
        $start   = '(?<![\w>:$])';
        $decode  = '(?:base64_decode|gzinflate|gzuncompress|gzdecode|str_rot13|rawurldecode|urldecode|hex2bin|strrev|convert_uudecode|file_get_contents)';
        // The names are split so that this file does not match itself.
        $shells  = implode('|', array('Files' . 'Man', 'WSO' . '_VERSION', 'b37' . '4k', 'c99' . 'shell', 'r57' . 'shell', 'Indo' . 'Xploit', 'Anonymous' . 'Fox', 'Leaf' . '\s?PHP' . 'Mailer'));
        return array(
            'shell'   => array("/(?:$shells)/i"),
            'visitor' => array(
                "/{$start}(?:eval|assert|system|exec|shell_exec|passthru|popen|proc_open|create_function)\s*\([^;]{0,120}$visitor/i",
                "/$visitor\s*(?:\[[^\]]{1,60}\]|\{[^}]{1,60}\})\s*\(/i",
                "/{$start}(?:file_put_contents|fwrite|fputs)\s*\([^;]{0,120}{$decode}\s*\(\s*$visitor/i",
            ),
            'hidden'  => array(
                "/{$start}(?:eval|assert|create_function|system|exec|shell_exec|passthru|popen|proc_open)\s*\(\s*(?:[\"'][^\"']{0,4}[\"']\s*[.,]\s*)?@?\\\\?{$decode}\s*\(/i",
                '/\$\{\s*["\']\\\\x[0-9a-f]{2}/i',
                '/(?:chr\s*\(\s*\d+\s*\)\s*\.\s*){12}/i',
            ),
            'include' => array(
                '/\b(?:include|require)(?:_once)?[\s(@]*["\']https?:/i',
                '/\b(?:include|require)(?:_once)?[\s(@]*["\'][^"\']{1,200}\.(?:ico|jpe?g|png|gif)["\']/i',
            ),
        );
    }

    /** Server settings that run hidden code or send visitors from search engines elsewhere. */
    private static function suspicious_rules($text, $in_uploads) {
        $text = preg_replace('/^\s*[#;].*$/m', '', $text);
        if (preg_match('/auto_(?:prepend|append)_file[\s=]+["\']?(?!none\b)([^"\'\s]+)/i', $text, $match) && basename($match[1]) !== 'wordfence-waf.php' && wp_normalize_path($match[1]) !== Recorder::file()) {
            return 'prepend';
        }
        foreach (preg_split('/\R/', $text) as $line) {
            if (preg_match('/^\s*(?:AddHandler|AddType|SetHandler)\s.*php/i', $line) && ($in_uploads || preg_match('/\.(?:jpe?g|png|gif|ico|txt|css)\b/i', $line))) {
                return 'handler';
            }
        }
        if (preg_match('/HTTP_REFERER\}?\s+\S*(?:google|bing|yahoo)/i', $text) && preg_match('~^\s*RewriteRule\s+\S+\s+["\']?https?://(?!%\{)~im', $text)) {
            return 'redirect';
        }
        return '';
    }

    /* ---- Words ---- */

    public static function describe(array $item) {
        $kinds   = array(
            'core_changed'   => __('WordPress file that has been changed', 'modus-security'),
            'core_missing'   => __('WordPress file that is missing', 'modus-security'),
            'core_extra'     => __('File that is not part of WordPress, in its own folders', 'modus-security'),
            'root_extra'     => __('PHP file that is not part of WordPress, beside it', 'modus-security'),
            'plugin_changed' => __('Plugin file that differs from the one on WordPress.org', 'modus-security'),
            'plugin_extra'   => __('PHP file that is not part of the plugin on WordPress.org', 'modus-security'),
            'uploads_php'    => __('PHP file in uploads, where there should be none', 'modus-security'),
            'changed'        => __('Changed without an update', 'modus-security'),
            'new'            => __('New file that did not come with an update', 'modus-security'),
            'added'          => __('Installed in the last 30 days, and not from WordPress.org', 'modus-security'),
            'unnamed'        => __('Must-use plugin that does not say what it is', 'modus-security'),
            'code'           => __('Suspicious contents', 'modus-security'),
        );
        $reasons = array(
            'shell'      => __('contains the name of a known hacking tool', 'modus-security'),
            'visitor'    => __('can run commands sent by a visitor', 'modus-security'),
            'hidden'     => __('runs code that has been disguised', 'modus-security'),
            'include'    => __('runs code from another site or from an image', 'modus-security'),
            'steals'     => __('steals login passwords', 'modus-security'),
            'hides_user' => __('hides a user from the user list', 'modus-security'),
            'image'      => __('an icon with PHP code inside', 'modus-security'),
            'prepend'    => __('makes the server run another file on every page', 'modus-security'),
            'handler'    => __('lets files that are not PHP run as PHP', 'modus-security'),
            'redirect'   => __('sends visitors from search engines to another site', 'modus-security'),
        );
        return (isset($kinds[$item['kind']]) ? $kinds[$item['kind']] : $item['kind']) . (isset($reasons[$item['reason']]) ? ': ' . $reasons[$item['reason']] : '');
    }
}
