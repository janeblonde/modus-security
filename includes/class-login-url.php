<?php
namespace ModusSecurity;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * Serves the login page at a private address and sends visitors who try
 * wp-login.php or wp-admin to the homepage. This keeps bots away; it is not a
 * substitute for the lockout and 2FA.
 */
class Login_Url {

    const QUERY_VAR = 'modus_security_login';

    public static function init() {
        // Without URL rewriting the private address could not load, and hiding
        // wp-login.php would then lock everyone out.
        if (!self::available()) {
            return;
        }

        add_action('init', array(__CLASS__, 'guard_wp_login'), 0);
        add_action('init', array(__CLASS__, 'add_rule'), 5);
        add_action('init', array(__CLASS__, 'guard_wp_admin'), 9);
        add_action('wp_loaded', array(__CLASS__, 'ensure_rule'));
        add_filter('query_vars', array(__CLASS__, 'query_vars'));
        add_action('template_redirect', array(__CLASS__, 'render'), 0);

        // Core forwards /login and /admin to the login page, revealing its address.
        remove_action('template_redirect', 'wp_redirect_admin_locations', 1000);

        add_filter('login_url', array(__CLASS__, 'login_url'), 10, 3);
        add_filter('site_url', array(__CLASS__, 'replace'));
        add_filter('network_site_url', array(__CLASS__, 'replace'));
        add_filter('wp_redirect', array(__CLASS__, 'replace'));
    }

    public static function available() {
        $structure = (string) get_option('permalink_structure');
        return $structure !== '' && strpos($structure, '/index.php') !== 0;
    }

    public static function slug() {
        $slug = (string) Settings::filter('login_slug', 'modus_hlm_login_slug', Settings::get('login_slug'));
        $slug = trim(preg_replace('~[^a-z0-9\-/_]~i', '', $slug), '/');
        return $slug !== '' ? $slug : 'signin';
    }

    public static function url() {
        return home_url('/' . self::slug() . '/');
    }

    private static function rule() {
        return '^' . self::slug() . '/?$';
    }

    private static function target() {
        return 'index.php?' . self::QUERY_VAR . '=1';
    }

    public static function add_rule() {
        add_rewrite_rule(self::rule(), self::target(), 'top');
    }

    /**
     * Rebuild the rewrite rules if ours is missing, e.g. after a new address.
     * Simple 2FA used the same pattern, so the target has to be checked too.
     */
    public static function ensure_rule() {
        $rules = get_option('rewrite_rules');
        if (is_array($rules) && (!isset($rules[self::rule()]) || $rules[self::rule()] !== self::target())) {
            flush_rewrite_rules(false);
        }
    }

    public static function query_vars($vars) {
        $vars[] = self::QUERY_VAR;
        return $vars;
    }

    public static function render() {
        if (!get_query_var(self::QUERY_VAR)) {
            return;
        }
        if (!defined('DONOTCACHEPAGE')) {
            define('DONOTCACHEPAGE', true);
        }
        self::restore_action();

        // wp-login.php expects to run in the global scope.
        global $user_login, $error, $action, $interim_login;
        $user_login = isset($user_login) ? $user_login : '';
        $error      = isset($error) ? $error : '';
        require_once ABSPATH . 'wp-login.php';
        exit;
    }

    /**
     * Put back the login "action" when the host has stripped it.
     *
     * WP Engine rewrites login form targets to /signin/?wpe-login=true, which
     * drops ?action=lostpassword and ?action=resetpass. WordPress then treats a
     * password reset as an empty login. Recover the action from the posted
     * field or, failing that, from the shape of the form.
     */
    private static function restore_action() {
        $posted = isset($_POST['action']) && is_string($_POST['action']) ? sanitize_key(wp_unslash($_POST['action'])) : '';
        if (empty($_GET['action']) && $posted !== '') {
            $_GET['action']     = $posted;
            $_REQUEST['action'] = $posted;
        }

        $current = self::requested_action();
        if (($current !== '' && $current !== 'login') || isset($_POST['pwd'])) {
            return;
        }
        if (isset($_POST['pass1']) || isset($_POST['rp_key'])) {
            $_GET['action']     = 'resetpass';
            $_REQUEST['action'] = 'resetpass';
        } elseif (isset($_POST['user_login']) && !isset($_POST['user_email'])) {
            $_GET['action']     = 'lostpassword';
            $_REQUEST['action'] = 'lostpassword';
        }
    }

    private static function requested_action() {
        return isset($_REQUEST['action']) && is_string($_REQUEST['action']) ? sanitize_key(wp_unslash($_REQUEST['action'])) : '';
    }

    /** Send direct visits to wp-login.php home, except flows core needs there. */
    public static function guard_wp_login() {
        if (!isset($GLOBALS['pagenow']) || $GLOBALS['pagenow'] !== 'wp-login.php') {
            return;
        }
        self::restore_action();
        $allowed = array('logout', 'postpass', 'confirm_admin_email', 'lostpassword', 'retrievepassword', 'rp', 'resetpass');
        if (in_array(self::requested_action(), $allowed, true) || isset($_GET['checkemail']) || isset($_GET['key'])) {
            return;
        }
        wp_safe_redirect(home_url('/'), 302);
        exit;
    }

    /** Send logged-out visits to wp-admin home, without revealing the address. */
    public static function guard_wp_admin() {
        if (!is_admin() || is_user_logged_in() || wp_doing_ajax() || (defined('WP_CLI') && WP_CLI)) {
            return;
        }
        // Public forms may post to admin-post.php.
        if (isset($GLOBALS['pagenow']) && $GLOBALS['pagenow'] === 'admin-post.php') {
            return;
        }
        wp_safe_redirect(home_url('/'), 302);
        exit;
    }

    public static function login_url($login_url, $redirect, $force_reauth) {
        $url = self::url();
        if (!empty($redirect)) {
            $url = add_query_arg('redirect_to', rawurlencode($redirect), $url);
        }
        return $force_reauth ? add_query_arg('reauth', '1', $url) : $url;
    }

    /**
     * Point this site's wp-login.php links and redirects, including core's
     * relative ones, at the private address.
     */
    public static function replace($url) {
        if (!is_string($url) || strpos($url, 'wp-login.php') === false) {
            return $url;
        }
        $parts = wp_parse_url($url);
        if (!is_array($parts) || !isset($parts['path']) || basename($parts['path']) !== 'wp-login.php') {
            return $url;
        }
        if (isset($parts['host']) && strcasecmp($parts['host'], (string) wp_parse_url(home_url(), PHP_URL_HOST)) !== 0) {
            return $url;
        }
        $query = isset($parts['query']) ? $parts['query'] : '';
        // This link is printed on public password-protected posts.
        if (strpos($query, 'action=postpass') !== false) {
            return $url;
        }
        return self::url() . ($query !== '' ? '?' . $query : '');
    }
}
