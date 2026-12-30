<?php
namespace ModusSecurity;

use WP_Error;
use WP_User;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * Two-factor login for every user.
 *
 * After a correct password a short-lived record is stored on the server. The
 * browser only holds a random token pointing to it, so a visitor cannot fake
 * the "password already checked" state.
 */
class Two_Factor {

    const META_SECRET     = 'modus_security_2fa_secret';
    const META_LAST_SLICE = 'modus_security_2fa_last_slice';

    const COOKIE         = 'modus_security_2fa';
    const SESSION_PREFIX = 'modus_security_sess_';
    const SESSION_TTL    = 600;

    const FAIL_PREFIX  = 'modus_security_2fa_fails_';
    const MAX_FAILURES = 5;
    const LOCK_SECONDS = 900;

    public static function init() {
        add_action('login_init', array(__CLASS__, 'prepare_request'), 5);
        // Last, so that every password and lockout check has already run.
        add_filter('authenticate', array(__CLASS__, 'authenticate'), 99);
        add_action('login_form', array(__CLASS__, 'render_form'));
        add_action('login_enqueue_scripts', array(__CLASS__, 'enqueue'));
    }

    public static function init_error_masking() {
        add_filter('wp_login_errors', array(__CLASS__, 'mask_errors'), 99);
    }

    /* ---- Enrolment data ---- */

    /** The user's secret, falling back to Simple 2FA's if it was never copied. */
    public static function get_secret($user_id) {
        $secret = get_user_meta($user_id, self::META_SECRET, true);
        return $secret ? $secret : (string) get_user_meta($user_id, 'simple_2fa_secret', true);
    }

    /** Forget the user's authenticator, including the copy Simple 2FA left behind. */
    public static function reset($user_id) {
        foreach (array(self::META_SECRET, self::META_LAST_SLICE, 'simple_2fa_secret', 'simple_2fa_enabled', 'simple_2fa_last_slice') as $key) {
            delete_user_meta($user_id, $key);
        }
        delete_transient(self::FAIL_PREFIX . $user_id);
    }

    /* ---- Login flow ---- */

    public static function prepare_request() {
        if (isset($_GET['modus_2fa_cancel'])) {
            self::end_session();
            wp_safe_redirect(wp_login_url());
            exit;
        }

        // Core rejects empty fields before we see the code, so fill them in.
        // Neither value is trusted: the user comes from the server-side session.
        $user = isset($_POST['modus_2fa_code']) ? self::pending_user() : false;
        if ($user) {
            $_POST['log'] = wp_slash($user->user_login);
            $_POST['pwd'] = 'modus-2fa-step';
        }
    }

    public static function authenticate($user) {
        if (isset($_POST['modus_2fa_code'])) {
            return self::check_code();
        }
        if (!$user instanceof WP_User) {
            return $user;
        }
        // XML-RPC and similar cannot show a code form.
        if (!defined('XMLRPC_REQUEST') || !XMLRPC_REQUEST) {
            self::start_session($user->ID);
        }
        return new WP_Error('modus_2fa_required', __('Two-factor authentication required.', 'modus-security'));
    }

    private static function check_code() {
        $user = self::pending_user();
        if (!$user) {
            return new WP_Error('modus_2fa_expired', __('Your authentication session has expired. Please log in again.', 'modus-security'));
        }
        $nonce = isset($_POST['modus_2fa_nonce']) ? sanitize_text_field(wp_unslash($_POST['modus_2fa_nonce'])) : '';
        if (!wp_verify_nonce($nonce, 'modus_2fa_verify')) {
            return new WP_Error('modus_2fa_nonce', __('Security check failed. Please try again.', 'modus-security'));
        }
        if (self::is_locked($user->ID)) {
            return new WP_Error('modus_2fa_locked', __('Too many invalid codes. Please wait before trying again.', 'modus-security'));
        }

        $code      = is_string($_POST['modus_2fa_code']) ? preg_replace('/\D/', '', wp_unslash($_POST['modus_2fa_code'])) : '';
        $secret    = self::get_secret($user->ID);
        $enrolling = $secret === '';
        if ($enrolling) {
            $session = self::session();
            $secret  = isset($session['new_secret']) ? $session['new_secret'] : '';
            if ($secret === '') {
                return new WP_Error('modus_2fa_expired', __('Setup session expired. Please try logging in again.', 'modus-security'));
            }
        }

        $slice = Totp::match($secret, $code);
        if ($slice === false) {
            self::record_failure($user->ID);
            return new WP_Error('modus_2fa_invalid', __('Invalid authentication code. Please check your authenticator app and try again.', 'modus-security'));
        }

        $last = max(
            (int) get_user_meta($user->ID, self::META_LAST_SLICE, true),
            (int) get_user_meta($user->ID, 'simple_2fa_last_slice', true)
        );
        if (!$enrolling && $slice <= $last) {
            self::record_failure($user->ID);
            return new WP_Error('modus_2fa_reused', __('This code has already been used. Please wait for a new code.', 'modus-security'));
        }

        if ($enrolling) {
            update_user_meta($user->ID, self::META_SECRET, $secret);
            Logger::log('2fa_setup', array('user_id' => $user->ID, 'result' => 'success'));
        }
        update_user_meta($user->ID, self::META_LAST_SLICE, $slice);
        delete_transient(self::FAIL_PREFIX . $user->ID);
        self::end_session();
        return $user;
    }

    /**
     * Replace login errors with one generic message, so they do not reveal
     * which usernames exist. Only the login form submits "pwd"; password reset
     * and registration errors are left alone.
     */
    public static function mask_errors($errors) {
        if (!isset($_POST['pwd']) || !is_wp_error($errors) || !$errors->has_errors()) {
            return $errors;
        }
        foreach ($errors->get_error_codes() as $code) {
            if ($code === 'test_cookie' || strpos($code, 'modus_2fa_') === 0) {
                return $errors;
            }
        }
        return new WP_Error('incorrect_password', __('Nope, try again!', 'modus-security'));
    }

    /* ---- Login page ---- */

    public static function enqueue() {
        if (!self::pending_user()) {
            return;
        }
        $url = plugin_dir_url(MODUS_SECURITY_FILE) . 'assets/';
        wp_enqueue_script('modus-security-qrcode', $url . 'qrcode.js', array(), '2.0.4', true);
        wp_enqueue_script('modus-security-login', $url . 'login.js', array('modus-security-qrcode'), MODUS_SECURITY_VERSION, true);
        wp_enqueue_style('modus-security-login', $url . 'login.css', array('login'), MODUS_SECURITY_VERSION);
    }

    public static function render_form() {
        $user = self::pending_user();
        if (!$user) {
            return;
        }

        if (self::get_secret($user->ID) === '') {
            // Keep one secret per session, so a mistyped code does not
            // invalidate the QR code the user has just scanned.
            $session = self::session();
            if (empty($session['new_secret'])) {
                $session['new_secret'] = Totp::generate_secret();
                self::save_session(self::token(), $session);
            }
            $secret = $session['new_secret'];
            $uri    = Totp::uri($secret, $user->user_email, wp_specialchars_decode(get_bloginfo('name'), ENT_QUOTES));
            ?>
            <div class="modus-2fa">
                <h3><?php esc_html_e('Set Up Two-Factor Authentication', 'modus-security'); ?></h3>
                <p><?php esc_html_e('Scan this QR code with Google Authenticator or any compatible app:', 'modus-security'); ?></p>
                <div id="modus-2fa-qr" data-uri="<?php echo esc_attr($uri); ?>"></div>
                <p><?php esc_html_e('Or enter this code manually:', 'modus-security'); ?></p>
                <p class="modus-2fa-secret"><?php echo esc_html(trim(chunk_split($secret, 4, ' '))); ?></p>
                <p><label for="modus_2fa_code"><?php esc_html_e('Then enter the 6-digit code below:', 'modus-security'); ?></label></p>
            </div>
            <?php
        } else {
            ?>
            <div class="modus-2fa">
                <h3><?php esc_html_e('Two-Factor Authentication', 'modus-security'); ?></h3>
                <p><label for="modus_2fa_code"><?php esc_html_e('Enter the 6-digit code from your authenticator app:', 'modus-security'); ?></label></p>
            </div>
            <?php
        }
        ?>
        <p>
            <input type="text" name="modus_2fa_code" id="modus_2fa_code" class="input" value="" maxlength="7"
                   pattern="[0-9]{3} ?[0-9]{3}" inputmode="numeric" autocomplete="one-time-code" placeholder="000000" required />
        </p>
        <?php wp_nonce_field('modus_2fa_verify', 'modus_2fa_nonce'); ?>
        <p class="modus-2fa-cancel">
            <a href="<?php echo esc_url(add_query_arg('modus_2fa_cancel', '1', wp_login_url())); ?>"><?php esc_html_e('Use a different account', 'modus-security'); ?></a>
        </p>
        <?php
    }

    /* ---- Server-side session ---- */

    private static function token() {
        $token = isset($_COOKIE[self::COOKIE]) && is_string($_COOKIE[self::COOKIE]) ? $_COOKIE[self::COOKIE] : '';
        return preg_match('/^[A-Za-z0-9]{40}$/D', $token) ? $token : '';
    }

    private static function session() {
        $token = self::token();
        $data  = $token === '' ? false : get_transient(self::SESSION_PREFIX . $token);
        return is_array($data) ? $data : array();
    }

    private static function save_session($token, array $data) {
        set_transient(self::SESSION_PREFIX . $token, $data, self::SESSION_TTL);
    }

    /** @return WP_User|false */
    private static function pending_user() {
        $session = self::session();
        return empty($session['user_id']) ? false : get_user_by('id', $session['user_id']);
    }

    private static function start_session($user_id) {
        self::end_session();
        $token = wp_generate_password(40, false);
        self::save_session($token, array('user_id' => (int) $user_id));
        self::send_cookie($token, time() + self::SESSION_TTL);
        $_COOKIE[self::COOKIE] = $token; // For the form rendered in this request.
    }

    private static function end_session() {
        $token = self::token();
        if ($token !== '') {
            delete_transient(self::SESSION_PREFIX . $token);
            self::send_cookie('', time() - YEAR_IN_SECONDS);
        }
        unset($_COOKIE[self::COOKIE]);
    }

    private static function send_cookie($value, $expires) {
        if (headers_sent()) {
            return;
        }
        setcookie(self::COOKIE, $value, array(
            'expires'  => $expires,
            'path'     => COOKIEPATH ? COOKIEPATH : '/',
            'domain'   => (string) COOKIE_DOMAIN,
            'secure'   => is_ssl(),
            'httponly' => true,
            'samesite' => 'Lax',
        ));
    }

    /* ---- Code attempts ---- */

    private static function is_locked($user_id) {
        $data = get_transient(self::FAIL_PREFIX . $user_id);
        return is_array($data) && $data['lock_until'] > time();
    }

    private static function record_failure($user_id) {
        Logger::log('2fa_failed', array('user_id' => $user_id, 'result' => 'fail'));

        $key  = self::FAIL_PREFIX . $user_id;
        $now  = time();
        $data = get_transient($key);
        if (!is_array($data) || $data['first'] + self::LOCK_SECONDS <= $now) {
            $data = array('count' => 0, 'first' => $now, 'lock_until' => 0);
        }
        $data['count']++;
        if ($data['count'] >= self::MAX_FAILURES) {
            // Start a clean count once the lock ends.
            $data['lock_until'] = $now + self::LOCK_SECONDS;
            $data['first']      = $now;
            Logger::log('2fa_locked', array(
                'user_id' => $user_id,
                'result'  => 'locked',
                'detail'  => sprintf('%d invalid codes; locked %d min', $data['count'], self::LOCK_SECONDS / 60),
            ));
        }
        set_transient($key, $data, max(1, $data['first'] + self::LOCK_SECONDS - $now));
    }
}
