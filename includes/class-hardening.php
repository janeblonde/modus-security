<?php
namespace ModusSecurity;

use WP_Error;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * Optional hardening. Everything is off until an administrator switches it on.
 *
 * The three folder options write a marked block to that folder's .htaccess file
 * and then request real files to see whether the block works. They are undone
 * at once if the server ignores them or if ordinary files stop loading.
 */
class Hardening {

    const OPTION = 'modus_security_hardening';
    const BEGIN  = '# BEGIN Modus Security';
    const END    = '# END Modus Security';

    /** Runs on plugins_loaded, for the options that need no files. */
    public static function init() {
        if (self::is_on('file_editor')) {
            // Not DISALLOW_FILE_EDIT: Sucuri defines that after plugins have loaded,
            // so defining it here would cause PHP warnings.
            add_filter('map_meta_cap', array(__CLASS__, 'block_editor'), 10, 2);
        }
        if (self::is_on('xmlrpc')) {
            if (defined('XMLRPC_REQUEST') && XMLRPC_REQUEST) {
                status_header(403);
                nocache_headers();
                exit;
            }
            add_filter('xmlrpc_enabled', '__return_false');
            remove_action('wp_head', 'rsd_link');
            add_filter('wp_headers', array(__CLASS__, 'remove_pingback_header'));
        }
        if (self::is_on('version')) {
            add_filter('the_generator', '__return_empty_string', 99);
            foreach (array('style_loader_src', 'script_loader_src', 'script_module_loader_src') as $hook) {
                add_filter($hook, array(__CLASS__, 'hide_version'), 99);
            }
        }
    }

    public static function options() {
        return array(
            'php_uploads'  => array(
                'label' => __('Block PHP in the uploads folder', 'modus-security'),
                'help'  => __('Stops an uploaded PHP file from running. Safe on nearly every site.', 'modus-security'),
            ),
            'php_includes' => array(
                'label' => __('Block PHP in wp-includes', 'modus-security'),
                'help'  => __('Stops visitors opening WordPress system files directly. WordPress itself still uses them.', 'modus-security'),
            ),
            'php_content'  => array(
                'label' => __('Block PHP in wp-content', 'modus-security'),
                'help'  => __('Also covers plugins and themes. A few plugins need their files opened directly. Test the site afterwards, and allow any file that is needed below.', 'modus-security'),
            ),
            'file_editor'  => array(
                'label' => __('Turn off the plugin and theme editor', 'modus-security'),
                'help'  => __('Stops anyone editing code from the WordPress admin. Updates still work.', 'modus-security'),
            ),
            'xmlrpc'       => array(
                'label' => __('Turn off XML-RPC', 'modus-security'),
                'help'  => __('An older way for apps to log in, often attacked. Jetpack and some mobile apps need it.', 'modus-security'),
            ),
            'version'      => array(
                'label' => __('Hide the WordPress version', 'modus-security'),
                'help'  => __('Removes the version number from public pages and feeds.', 'modus-security'),
            ),
        );
    }

    /* ---- State ---- */

    private static function state() {
        $state = get_option(self::OPTION, array());
        return array_merge(array('on' => array(), 'allowed' => array(), 'unconfirmed' => array()), is_array($state) ? $state : array());
    }

    public static function is_on($key) {
        return in_array($key, self::state()['on'], true);
    }

    /** True if the option is on but the server's answer could not be checked. */
    public static function is_unconfirmed($key) {
        return in_array($key, self::state()['unconfirmed'], true);
    }

    /** True if the option is on but its .htaccess rules have since gone. */
    public static function is_missing($key) {
        return self::is_on($key) && self::is_folder($key) && !self::has_rules($key);
    }

    /**
     * Who already provides this protection, if we do not: 'sucuri', 'other' or ''.
     * We leave such settings alone and do not add our own on top.
     */
    public static function set_elsewhere($key) {
        if (self::is_on($key)) {
            return '';
        }
        if (self::is_folder($key)) {
            return self::has_sucuri_rules($key) ? 'sucuri' : '';
        }
        if ($key === 'file_editor') {
            if (!(defined('DISALLOW_FILE_EDIT') && DISALLOW_FILE_EDIT) && !(defined('DISALLOW_FILE_MODS') && DISALLOW_FILE_MODS)) {
                return '';
            }
            return self::has_sucuri_constant() ? 'sucuri' : 'other';
        }
        if ($key === 'xmlrpc') {
            $sucuri = array('SucuriScanHardening', 'xmlrpcEnabled');
            return is_callable($sucuri) && !call_user_func($sucuri, true) ? 'sucuri' : '';
        }
        // Sucuri removes the version from the page header whenever it is active.
        return defined('SUCURISCAN') && !has_action('wp_head', 'wp_generator') ? 'sucuri' : '';
    }

    /** Sucuri hides less of the version than we do, so ours may be added to it. */
    public static function can_switch_on($key) {
        return $key === 'version' || self::set_elsewhere($key) === '';
    }

    /** Sucuri's rules, which keep working even if its plugin is later removed. */
    private static function has_sucuri_rules($key) {
        // Sucuri always uses wp-content/uploads, wherever uploads are really kept.
        $file = ($key === 'php_uploads' ? WP_CONTENT_DIR . '/uploads' : self::folder($key)) . '/.htaccess';
        if (!is_file($file)) {
            return false;
        }
        $content = preg_replace('/\s+/', ' ', (string) file_get_contents($file));
        $current = '<FilesMatch "\.(?i:php)$"> <IfModule !mod_authz_core.c> Order allow,deny Deny from all </IfModule> <IfModule mod_authz_core.c> Require all denied </IfModule> </FilesMatch>';
        return strpos($content, $current) !== false || strpos($content, '<Files *.php> deny from all </Files>') !== false;
    }

    /** Sucuri adds its line to the very end of wp-config.php, where people do not. */
    private static function has_sucuri_constant() {
        $file = file_exists(ABSPATH . 'wp-config.php') ? ABSPATH . 'wp-config.php' : dirname(ABSPATH) . '/wp-config.php';
        $text = is_readable($file) ? (string) file_get_contents($file) : '';
        $end  = strrpos($text, 'wp-settings.php');
        return $end !== false && strpos($text, "define('DISALLOW_FILE_EDIT', true);", $end) !== false;
    }

    public static function allowed_files() {
        return self::state()['allowed'];
    }

    public static function is_folder($key) {
        return strpos($key, 'php_') === 0;
    }

    /** Folders are shared by a whole network, so only a super admin may change them. */
    public static function can_change($key) {
        return current_user_can('manage_options') && (!is_multisite() || !self::is_folder($key) || (is_main_site() && is_super_admin()));
    }

    /** @return true|WP_Error */
    public static function switch_on($key) {
        if (!self::can_switch_on($key)) {
            return new WP_Error('modus_elsewhere', __('Nothing was changed. This is already set outside Modus Security.', 'modus-security'));
        }
        $confirmed = true;
        if (self::is_folder($key)) {
            $confirmed = self::protect($key);
            if (is_wp_error($confirmed)) {
                return $confirmed;
            }
        }
        $state                = self::state();
        $state['on']          = array_values(array_unique(array_merge($state['on'], array($key))));
        $state['unconfirmed'] = array_values(array_diff($state['unconfirmed'], array($key)));
        if (!$confirmed) {
            $state['unconfirmed'][] = $key;
        }
        update_option(self::OPTION, $state);
        return true;
    }

    /** @return true|WP_Error */
    public static function switch_off($key) {
        if (self::is_folder($key) && !self::remove_rules($key)) {
            return self::write_error($key);
        }
        $state                = self::state();
        $state['on']          = array_values(array_diff($state['on'], array($key)));
        $state['unconfirmed'] = array_values(array_diff($state['unconfirmed'], array($key)));
        update_option(self::OPTION, $state);
        return true;
    }

    /**
     * Save the PHP files that may still be opened directly in wp-content.
     *
     * @return true|WP_Error
     */
    public static function save_allowed($text) {
        $names = array();
        foreach (preg_split('/[\s,]+/', (string) $text, -1, PREG_SPLIT_NO_EMPTY) as $name) {
            if (!preg_match('/^[A-Za-z0-9_][A-Za-z0-9._-]*\.php$/D', $name)) {
                /* translators: %s: what the user typed */
                return new WP_Error('modus_allowed', sprintf(__('"%s" is not a PHP file name. Enter names only, such as ajax.php, without folders.', 'modus-security'), $name));
            }
            $names[] = $name;
        }
        $previous         = self::state();
        $state            = $previous;
        $state['allowed'] = array_values(array_unique($names));
        update_option(self::OPTION, $state);

        if (self::is_on('php_content')) {
            $result = self::switch_on('php_content');
            if (is_wp_error($result)) {
                $previous['on'] = self::has_rules('php_content') ? $previous['on'] : array_values(array_diff($previous['on'], array('php_content')));
                update_option(self::OPTION, $previous);
                return $result;
            }
        }
        return true;
    }

    /* ---- Plugin activation ---- */

    /** Take the rules out, but remember the choices. */
    public static function on_deactivate() {
        foreach (array_filter(self::state()['on'], array(__CLASS__, 'is_folder')) as $key) {
            self::remove_rules($key);
        }
    }

    /** Put back the rules for options that were on before deactivation. */
    public static function on_activate() {
        foreach (array_filter(self::state()['on'], array(__CLASS__, 'is_folder')) as $key) {
            if (is_wp_error(self::switch_on($key))) {
                self::switch_off($key);
            }
        }
    }

    /* ---- Folder rules ---- */

    private static function folder($key) {
        if ($key === 'php_uploads') {
            $uploads = wp_get_upload_dir();
            return $uploads['basedir'];
        }
        return $key === 'php_includes' ? ABSPATH . WPINC : WP_CONTENT_DIR;
    }

    private static function rules($key) {
        // wp-tinymce.php and ms-files.php are the two core files visitors may need.
        $allowed = array('php_includes' => array('wp-tinymce.php', 'ms-files.php'), 'php_content' => self::allowed_files());
        $lines   = array_merge(
            array(self::BEGIN, '<FilesMatch "(?i)\.(php[0-9]*|phtml?|pht|phps|phar)(\.[^.]*)*$">'),
            self::access('denied'),
            array('</FilesMatch>')
        );
        foreach (isset($allowed[$key]) ? $allowed[$key] : array() as $name) {
            $lines = array_merge($lines, array('<Files "' . $name . '">'), self::access('granted'), array('</Files>'));
        }
        $lines[] = self::END;
        return implode("\n", $lines) . "\n";
    }

    private static function access($what) {
        $old = $what === 'granted' ? array('    Order deny,allow', '    Allow from all') : array('    Order allow,deny', '    Deny from all');
        return array_merge(
            array('  <IfModule mod_authz_core.c>', '    Require all ' . $what, '  </IfModule>', '  <IfModule !mod_authz_core.c>'),
            $old,
            array('  </IfModule>')
        );
    }

    /**
     * Write the rules and prove that they work.
     *
     * @return bool|WP_Error True if confirmed, false if PHP could not be checked.
     */
    private static function protect($key) {
        $folder = self::folder($key);
        $file   = $folder . '/.htaccess';
        $before = is_file($file) ? file_get_contents($file) : null;
        if (!is_dir($folder) || $before === false) {
            return self::write_error($key);
        }

        $probe = self::make_probe($key);
        if (is_wp_error($probe)) {
            return $probe;
        }
        try {
            if (self::fetch($probe['static']) !== 200) {
                return new WP_Error('modus_unchecked', __('Nothing was changed. This site could not load one of its own files, so there was no safe way to check that the rules work.', 'modus-security'));
            }
            if (!self::write($file, self::without_rules((string) $before) . self::rules($key))) {
                self::restore($file, $before);
                return self::write_error($key);
            }
            if (self::fetch($probe['static']) !== 200) {
                self::restore($file, $before);
                return new WP_Error('modus_broken', __('Nothing was changed. This server does not accept the rules: ordinary files stopped loading, so they were removed again.', 'modus-security'));
            }
            $php = self::fetch($probe['php']);
        } finally {
            foreach ($probe['files'] as $temporary) {
                unlink($temporary);
            }
        }

        if ($php === 200) {
            self::restore($file, $before);
            return new WP_Error('modus_ignored', sprintf(
                /* translators: %s: folder path */
                __('Nothing was changed. This server ignores .htaccess files, which is normal for nginx. Ask your host to block PHP in %s instead.', 'modus-security'),
                self::display_path($folder)
            ));
        }
        return $php === 403 || $php === 404;
    }

    /** A PHP file and an ordinary file to request inside the folder. */
    private static function make_probe($key) {
        if ($key === 'php_includes') {
            return array('php' => includes_url('version.php'), 'static' => includes_url('images/blank.gif'), 'files' => array());
        }
        $folder = self::folder($key);
        $url    = $key === 'php_uploads' ? wp_get_upload_dir()['baseurl'] : content_url();
        $name   = '/modus-check-' . strtolower(wp_generate_password(12, false));
        $files  = array();
        foreach (array('.php' => "<?php // Temporary Modus Security check.\n", '.txt' => "Temporary Modus Security check.\n") as $extension => $content) {
            if (!self::write($folder . $name . $extension, $content)) {
                array_map('unlink', $files);
                return self::write_error($key);
            }
            $files[] = $folder . $name . $extension;
        }
        return array('php' => $url . $name . '.php', 'static' => $url . $name . '.txt', 'files' => $files);
    }

    /** @return int HTTP status, or 0 if the answer did not come from this server. */
    private static function fetch($url) {
        $response = wp_remote_get(add_query_arg('modus', wp_generate_password(8, false), $url), array(
            'timeout'     => 10,
            'redirection' => 0,
            'sslverify'   => apply_filters('https_local_ssl_verify', false),
            'headers'     => array('Cache-Control' => 'no-cache'),
        ));
        // A Cloudflare challenge is also a 403, but says nothing about our rules.
        if (is_wp_error($response) || wp_remote_retrieve_header($response, 'cf-mitigated')) {
            return 0;
        }
        return (int) wp_remote_retrieve_response_code($response);
    }

    private static function write($file, $content) {
        return @file_put_contents($file, $content, LOCK_EX) === strlen($content);
    }

    private static function restore($file, $before) {
        if ($before !== null) {
            self::write($file, $before);
        } elseif (is_file($file)) {
            unlink($file);
        }
    }

    private static function has_rules($key) {
        $file = self::folder($key) . '/.htaccess';
        return is_file($file) && strpos((string) file_get_contents($file), self::BEGIN) !== false;
    }

    private static function without_rules($content) {
        return preg_replace('/^' . preg_quote(self::BEGIN, '/') . '.*?^' . preg_quote(self::END, '/') . '\R?/ms', '', $content === '' || substr($content, -1) === "\n" ? $content : $content . "\n");
    }

    private static function remove_rules($key) {
        if (!self::has_rules($key)) {
            return true;
        }
        $file = self::folder($key) . '/.htaccess';
        $rest = self::without_rules((string) file_get_contents($file));
        return trim($rest) === '' ? @unlink($file) : self::write($file, $rest);
    }

    private static function display_path($folder) {
        return strpos($folder, ABSPATH) === 0 ? substr($folder, strlen(ABSPATH)) : $folder;
    }

    private static function write_error($key) {
        /* translators: %s: folder path */
        return new WP_Error('modus_write', sprintf(__('WordPress is not allowed to write to %s, so nothing was changed.', 'modus-security'), self::display_path(self::folder($key))));
    }

    /* ---- Filters ---- */

    public static function block_editor($caps, $cap) {
        return in_array($cap, array('edit_files', 'edit_plugins', 'edit_themes'), true) ? array('do_not_allow') : $caps;
    }

    public static function remove_pingback_header($headers) {
        unset($headers['X-Pingback']);
        return $headers;
    }

    /** Swap ?ver=<WordPress version> for a code that still changes on updates. */
    public static function hide_version($src) {
        $version = get_bloginfo('version');
        if (!is_string($src) || strpos($src, 'ver=' . $version) === false) {
            return $src;
        }
        return preg_replace('/([?&]ver=)' . preg_quote($version, '/') . '(?=&|#|$)/', '${1}' . substr(wp_hash($version), 0, 8), $src);
    }
}
