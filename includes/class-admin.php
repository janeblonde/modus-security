<?php
namespace ModusSecurity;

if (!defined('ABSPATH')) {
    exit;
}

/** Settings page, security log page and the 2FA reset on user profiles. */
class Admin {

    public static function init() {
        add_action('admin_menu', array(__CLASS__, 'menu'));
        add_action('admin_init', array(__CLASS__, 'register_settings'));
        add_action('admin_notices', array(__CLASS__, 'notices'));
        add_filter('plugin_action_links_' . plugin_basename(MODUS_SECURITY_FILE), array(__CLASS__, 'action_links'));
        add_filter('admin_footer_text', array(__CLASS__, 'footer'));

        add_action('admin_post_modus_security_hardening', array(__CLASS__, 'save_hardening'));
        add_action('admin_post_modus_security_monitor', array(__CLASS__, 'save_monitor'));
        add_action('admin_post_modus_security_recorder', array(__CLASS__, 'save_recorder'));
        add_action('admin_post_modus_security_scan_now', array(__CLASS__, 'scan_now'));

        add_action('show_user_profile', array(__CLASS__, 'profile_fields'));
        add_action('edit_user_profile', array(__CLASS__, 'profile_fields'));
        add_action('personal_options_update', array(__CLASS__, 'save_profile'));
        add_action('edit_user_profile_update', array(__CLASS__, 'save_profile'));
    }

    public static function menu() {
        add_options_page(__('Modus Security', 'modus-security'), __('Modus Security', 'modus-security'), 'manage_options', 'modus-security', array(__CLASS__, 'settings_page'));
        add_management_page(__('Security Log', 'modus-security'), __('Security Log', 'modus-security'), 'manage_options', 'modus-security-log', array(__CLASS__, 'log_page'));
    }

    public static function register_settings() {
        register_setting('modus_security', Settings::OPTION, array('sanitize_callback' => array(Settings::class, 'sanitize')));
    }

    public static function action_links($links) {
        array_unshift($links, '<a href="' . esc_url(admin_url('options-general.php?page=modus-security')) . '">' . esc_html__('Settings', 'modus-security') . '</a>');
        return $links;
    }

    /** The running version, which confirms a deploy is live behind opcache. */
    public static function footer($text) {
        return $text . ' <span style="opacity:.6;">| Modus Security v' . esc_html(MODUS_SECURITY_VERSION) . '</span>';
    }

    public static function notices() {
        if (!current_user_can('activate_plugins')) {
            return;
        }
        if (Migration::legacy_login_active()) {
            echo '<div class="notice notice-warning"><p>' . esc_html__('Modus Security: the older Simple 2FA plugin is still active, so it is handling logins. Deactivate it to let Modus Security take over.', 'modus-security') . '</p></div>';
        } elseif (get_option(Migration::NOTICE_OPTION)) {
            delete_option(Migration::NOTICE_OPTION);
            echo '<div class="notice notice-success is-dismissible"><p>' . esc_html__('Modus Security has replaced and deactivated the older Modus plugins. Existing 2FA setups still work, and the old plugins can now be deleted.', 'modus-security') . '</p></div>';
        }
        if (Settings::get('login_url_enabled') && !Login_Url::available()) {
            echo '<div class="notice notice-warning"><p>' . esc_html__('Modus Security: the private login address needs permalinks. Choose any option other than Plain under Settings, Permalinks. Until then, wp-login.php stays available.', 'modus-security') . '</p></div>';
        }
        if (defined('MODUS_SECURITY_DISABLE') && MODUS_SECURITY_DISABLE) {
            echo '<div class="notice notice-error"><p>' . esc_html__('Modus Security is switched off by MODUS_SECURITY_DISABLE in wp-config.php.', 'modus-security') . '</p></div>';
        }
    }

    private static function checkbox($key, $label) {
        printf(
            '<label><input type="checkbox" name="%s[%s]" value="1" %s /> %s</label>',
            esc_attr(Settings::OPTION),
            esc_attr($key),
            checked((bool) Settings::get($key), true, false),
            esc_html($label)
        );
    }

    public static function settings_page() {
        $slug = Settings::get('login_slug');
        ?>
        <div class="wrap">
            <h1><?php esc_html_e('Modus Security', 'modus-security'); ?></h1>
            <form method="post" action="options.php">
                <?php settings_fields('modus_security'); ?>
                <table class="form-table" role="presentation">
                    <tr>
                        <th scope="row"><?php esc_html_e('Two-factor login', 'modus-security'); ?></th>
                        <td><?php self::checkbox('two_factor_enabled', __('Require an authenticator app code from every user', 'modus-security')); ?></td>
                    </tr>
                    <tr>
                        <th scope="row"><?php esc_html_e('Login lockout', 'modus-security'); ?></th>
                        <td><?php self::checkbox('lockout_enabled', __('Block repeated failed logins (by default 3 in 20 minutes, blocked for 20 minutes)', 'modus-security')); ?></td>
                    </tr>
                    <tr>
                        <th scope="row"><?php esc_html_e('Private login address', 'modus-security'); ?></th>
                        <td>
                            <?php self::checkbox('login_url_enabled', __('Hide wp-login.php and use this address instead:', 'modus-security')); ?>
                            <p>
                                <code><?php echo esc_html(home_url('/')); ?></code>
                                <input type="text" name="<?php echo esc_attr(Settings::OPTION); ?>[login_slug]" value="<?php echo esc_attr($slug); ?>" aria-label="<?php esc_attr_e('Login address', 'modus-security'); ?>" />
                            </p>
                            <?php if (Login_Url::slug() !== $slug) : ?>
                                <p class="description"><?php
                                    /* translators: %s: login address in use */
                                    printf(esc_html__('Custom code on this site overrides this. The address in use is %s', 'modus-security'), '<code>' . esc_html(Login_Url::url()) . '</code>');
                                ?></p>
                            <?php endif; ?>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><?php esc_html_e('REST API', 'modus-security'); ?></th>
                        <td>
                            <?php self::checkbox('rest_enabled', __('Restrict the REST API for visitors who are not logged in:', 'modus-security')); ?>
                            <p>
                                <select name="<?php echo esc_attr(Settings::OPTION); ?>[rest_mode]" aria-label="<?php esc_attr_e('REST API restriction', 'modus-security'); ?>">
                                    <option value="all" <?php selected(Settings::get('rest_mode'), 'all'); ?>><?php esc_html_e('Block everything', 'modus-security'); ?></option>
                                    <option value="users" <?php selected(Settings::get('rest_mode'), 'users'); ?>><?php esc_html_e('Block only the user list', 'modus-security'); ?></option>
                                </select>
                            </p>
                            <p class="description"><?php esc_html_e('Some contact forms and shop checkouts use the REST API for visitors. If one stops working, choose "Block only the user list".', 'modus-security'); ?></p>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><?php esc_html_e('Update checks', 'modus-security'); ?></th>
                        <td>
                            <?php self::checkbox('hourly_updates', __('Look for WordPress, plugin and theme updates every hour instead of every 12 hours', 'modus-security')); ?>
                            <p class="description"><?php
                                $checked = Update_Checker::last_checked();
                                esc_html_e('This only finds updates. It does not install them.', 'modus-security');
                                if ($checked) {
                                    /* translators: %s: a length of time, such as "20 minutes" */
                                    echo ' ' . esc_html(sprintf(__('Plugins were last checked %s ago.', 'modus-security'), human_time_diff($checked)));
                                }
                            ?></p>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><?php esc_html_e('Dashboard updates', 'modus-security'); ?></th>
                        <td>
                            <?php self::checkbox('remote_updates', __('Let the WP Sitters dashboard install plugin and theme updates on this site', 'modus-security')); ?>
                            <p class="description"><?php esc_html_e('Only works once the site is connected below. Only updates that WordPress already offers here can be installed.', 'modus-security'); ?></p>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><?php esc_html_e('File scan', 'modus-security'); ?></th>
                        <td>
                            <?php self::checkbox('file_scan', __('Check the site\'s files for signs of a hack every day', 'modus-security')); ?>
                            <p class="description"><?php esc_html_e('It only looks. It never changes or deletes a file.', 'modus-security'); ?></p>
                        </td>
                    </tr>
                </table>
                <?php submit_button(); ?>
            </form>
            <?php self::monitor_section(); ?>
            <?php self::recorder_section(); ?>
            <?php self::scan_section(); ?>
            <?php self::hardening_section(); ?>
        </div>
        <?php
    }

    /** Shows the result of the last button press, once. */
    private static function show_notice($section) {
        $name   = 'modus_security_notice_' . get_current_user_id();
        $notice = get_transient($name);
        if (is_array($notice) && isset($notice['section']) && $notice['section'] === $section) {
            delete_transient($name);
            printf('<div class="notice notice-%s inline"><p>%s</p></div>', $notice['ok'] ? 'success' : 'error', esc_html($notice['text']));
        }
    }

    private static function finish($section, $ok, $text) {
        set_transient('modus_security_notice_' . get_current_user_id(), array('section' => $section, 'ok' => $ok, 'text' => $text), MINUTE_IN_SECONDS);
        wp_safe_redirect(admin_url('options-general.php?page=modus-security#' . $section));
        exit;
    }

    private static function monitor_section() {
        $status = Monitor::status();
        ?>
        <h2 id="monitor"><?php esc_html_e('WP Sitters dashboard', 'modus-security'); ?></h2>
        <?php self::show_notice('monitor'); ?>
        <form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>">
            <input type="hidden" name="action" value="modus_security_monitor" />
            <?php wp_nonce_field('modus_security_monitor'); ?>
            <?php if (Monitor::is_connected()) : ?>
                <p><?php
                    if ($status['last_ok']) {
                        /* translators: %s: a length of time, such as "20 minutes" */
                        echo esc_html(sprintf(__('Connected. The last report was sent %s ago.', 'modus-security'), human_time_diff($status['last_ok'])));
                    } else {
                        esc_html_e('Connected, but no report has been sent yet.', 'modus-security');
                    }
                ?></p>
                <?php if ($status['error'] !== '') : ?>
                    <p style="color:#b32d2e;"><?php echo esc_html($status['error']); ?></p>
                <?php endif; ?>
                <p>
                    <button type="submit" class="button" name="change" value="send"><?php esc_html_e('Send a report now', 'modus-security'); ?></button>
                    <button type="submit" class="button" name="change" value="disconnect"><?php esc_html_e('Disconnect', 'modus-security'); ?></button>
                </p>
            <?php else : ?>
                <p><?php esc_html_e('Not connected, so nothing is sent. To see this site in the dashboard, add it there and paste its connection key here.', 'modus-security'); ?></p>
                <p>
                    <input type="text" class="regular-text code" name="key" autocomplete="off" spellcheck="false" placeholder="wps_..." aria-label="<?php esc_attr_e('Connection key', 'modus-security'); ?>" />
                    <button type="submit" class="button" name="change" value="connect"><?php esc_html_e('Connect', 'modus-security'); ?></button>
                </p>
            <?php endif; ?>
            <p class="description"><?php esc_html_e('Once connected, the site sends its security log (including usernames and IP addresses), its settings on this page, its WordPress and PHP versions, its plugins and themes, any updates waiting, and the names of files the file scan found. The dashboard can ask for a report or a file scan early, and for the code of a file that the scan found, but no other file. It can also install updates that WordPress offers here, unless you switch that off above. It cannot change anything else.', 'modus-security'); ?></p>
        </form>
        <?php
    }

    private static function recorder_section() {
        if (!Monitor::is_connected() || !is_main_site()) {
            return;
        }
        $status = Recorder::status();
        ?>
        <h2 id="recorder"><?php esc_html_e('Access and error logs', 'modus-security'); ?></h2>
        <?php self::show_notice('recorder'); ?>
        <form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>">
            <input type="hidden" name="action" value="modus_security_recorder" />
            <?php wp_nonce_field('modus_security_recorder'); ?>
            <p><?php
                if ($status['state'] === 'off') {
                    esc_html_e('Off.', 'modus-security');
                } elseif ($status['state'] === 'missing') {
                    esc_html_e('Stopped, because its setting has been removed from this site. Switch it on again to repair it.', 'modus-security');
                } else {
                    /* translators: %s: a length of time, such as "20 minutes" */
                    echo esc_html($status['last_ok'] ? sprintf(__('On. Logs were last sent to the dashboard %s ago.', 'modus-security'), human_time_diff($status['last_ok'])) : __('On. The first logs will be sent within a few minutes.', 'modus-security'));
                }
            ?></p>
            <?php if ($status['error'] !== '') : ?>
                <p style="color:#b32d2e;"><?php echo esc_html($status['error']); ?></p>
            <?php endif; ?>
            <p>
                <?php if ($status['state'] !== 'on') : ?>
                    <button type="submit" class="button" name="change" value="on"><?php esc_html_e('Switch on', 'modus-security'); ?></button>
                <?php endif; ?>
                <?php if ($status['state'] !== 'off') : ?>
                    <button type="submit" class="button" name="change" value="off"><?php esc_html_e('Switch off', 'modus-security'); ?></button>
                <?php endif; ?>
            </p>
            <p class="description"><?php esc_html_e('Records every request that runs PHP on this site, including files that are not part of WordPress, and PHP errors. It notes the time, IP address, page address, response, browser and referring page, never form contents, cookies or passwords. The dashboard keeps the logs for 90 days. IP addresses are personal data, so mention this in the site\'s privacy policy. Images and cached pages do not run PHP, so they are not recorded.', 'modus-security'); ?></p>
            <p class="description"><strong><?php esc_html_e('Switch this off before copying or moving the site to another server. The copy will not load otherwise.', 'modus-security'); ?></strong></p>
        </form>
        <?php
    }

    public static function save_recorder() {
        check_admin_referer('modus_security_recorder');
        if (!current_user_can('manage_options')) {
            wp_die(esc_html__('You cannot change this setting.', 'modus-security'), '', array('response' => 403));
        }
        $on     = isset($_POST['change']) && $_POST['change'] === 'on';
        $result = $on ? Recorder::switch_on() : Recorder::switch_off();
        Logger::log('recorder_' . ($on ? 'on' : 'off'), array('user_id' => get_current_user_id(), 'result' => is_wp_error($result) ? 'fail' : 'success'));
        self::finish('recorder', $result === true, is_wp_error($result) ? $result->get_error_message() : ($on ? __('Switched on. It can take five minutes to start on some servers.', 'modus-security') : __('Switched off.', 'modus-security')));
    }

    private static function scan_section() {
        if (!Scanner::is_on()) {
            return;
        }
        $results = Scanner::results();
        ?>
        <h2 id="scan"><?php esc_html_e('File scan', 'modus-security'); ?></h2>
        <?php self::show_notice('scan'); ?>
        <p><?php
            if (Scanner::is_running()) {
                esc_html_e('A scan is running. It carries on in the background as the site gets visits.', 'modus-security');
            } elseif (!$results['time']) {
                esc_html_e('Not scanned yet.', 'modus-security');
            } else {
                /* translators: 1: a length of time, such as "20 minutes", 2: number of files */
                echo esc_html(sprintf(__('Last scan %1$s ago: %2$s files checked.', 'modus-security'), human_time_diff($results['time']), number_format_i18n($results['files']))) . ' ';
                /* translators: %s: number of files */
                echo esc_html($results['total'] ? sprintf(_n('%s to look at.', '%s to look at.', $results['total'], 'modus-security'), number_format_i18n($results['total'])) : __('Nothing suspicious found.', 'modus-security'));
                if (!$results['core']) {
                    echo ' ' . esc_html__('WordPress itself could not be checked, because WordPress.org gave no fingerprints for it.', 'modus-security');
                }
            }
        ?></p>
        <?php if ($results['found']) : ?>
            <table class="widefat striped" style="max-width:1000px;">
                <thead><tr><th><?php esc_html_e('File', 'modus-security'); ?></th><th><?php esc_html_e('Why', 'modus-security'); ?></th><th><?php esc_html_e('Last changed', 'modus-security'); ?></th></tr></thead>
                <tbody>
                <?php foreach ($results['found'] as $item) : ?>
                    <tr><td><code style="word-break:break-all;"><?php echo esc_html($item['path']); ?></code></td><td><?php echo Scanner::is_serious($item) ? '<strong>' . esc_html(Scanner::describe($item)) . '</strong>' : esc_html(Scanner::describe($item)); ?></td><td><?php echo $item['time'] ? esc_html(wp_date(get_option('date_format'), $item['time'])) : ''; ?></td></tr>
                <?php endforeach; ?>
                </tbody>
            </table>
            <p class="description"><?php esc_html_e('Some of these can have an ordinary reason, so check before deleting anything. The ones in bold matter most.', 'modus-security'); ?></p>
        <?php endif; ?>
        <form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>">
            <input type="hidden" name="action" value="modus_security_scan_now" />
            <?php wp_nonce_field('modus_security_scan_now'); ?>
            <p><button type="submit" class="button"><?php esc_html_e('Scan now', 'modus-security'); ?></button></p>
        </form>
        <?php
    }

    public static function scan_now() {
        check_admin_referer('modus_security_scan_now');
        if (!current_user_can('manage_options')) {
            wp_die(esc_html__('You cannot change this setting.', 'modus-security'), '', array('response' => 403));
        }
        $done = Scanner::is_on() ? Scanner::step() : null;
        self::finish('scan', true, $done ? __('Scan finished.', 'modus-security') : __('The scan has started and will carry on in the background. Come back in a few minutes.', 'modus-security'));
    }

    public static function save_monitor() {
        check_admin_referer('modus_security_monitor');
        if (!current_user_can('manage_options')) {
            wp_die(esc_html__('You cannot change this setting.', 'modus-security'), '', array('response' => 403));
        }
        $change = isset($_POST['change']) && is_string($_POST['change']) ? sanitize_key($_POST['change']) : '';
        if ($change === 'disconnect') {
            Monitor::disconnect();
            self::finish('monitor', true, __('Disconnected. Nothing more will be sent.', 'modus-security'));
        }
        $result = $change === 'connect'
            ? Monitor::connect(isset($_POST['key']) && is_string($_POST['key']) ? sanitize_text_field(wp_unslash($_POST['key'])) : '')
            : Monitor::run();
        if (is_wp_error($result)) {
            $text = $result->get_error_message();
            if ($change === 'connect' && Monitor::is_connected()) {
                $text .= ' ' . __('The key was saved, and the site will keep trying every hour.', 'modus-security');
            }
            self::finish('monitor', false, $text);
        }
        self::finish('monitor', true, $change === 'connect' ? __('Connected. The first report has been sent.', 'modus-security') : __('Report sent.', 'modus-security'));
    }

    private static function hardening_section() {
        ?>
        <h2 id="hardening"><?php esc_html_e('Hardening', 'modus-security'); ?></h2>
        <?php self::show_notice('hardening'); ?>
        <p><?php esc_html_e('Switch these on one at a time and check the site after each one. Each can be switched off again. Anything already set by Sucuri is left alone and can be changed in Sucuri.', 'modus-security'); ?></p>
        <form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>">
            <input type="hidden" name="action" value="modus_security_hardening" />
            <?php wp_nonce_field('modus_security_hardening'); ?>
            <table class="widefat striped" style="max-width:960px;">
                <tbody>
                <?php foreach (Hardening::options() as $key => $option) : ?>
                    <tr>
                        <td><strong><?php echo esc_html($option['label']); ?></strong><br /><?php echo esc_html($option['help']); ?>
                            <?php if ($key === 'version' && Hardening::set_elsewhere($key) === 'sucuri') : ?>
                                <?php esc_html_e('Sucuri hides it in the page header only. Switch this on to cover feeds and file addresses too.', 'modus-security'); ?>
                            <?php endif; ?>
                        </td>
                        <td style="width:180px;"><?php echo esc_html(self::hardening_status($key)); ?></td>
                        <td style="width:110px;">
                            <?php if (Hardening::can_change($key) && (Hardening::is_on($key) || Hardening::can_switch_on($key))) : ?>
                                <button type="submit" class="button" name="change" value="<?php echo esc_attr((Hardening::is_on($key) ? 'off:' : 'on:') . $key); ?>" aria-label="<?php echo esc_attr((Hardening::is_on($key) ? __('Switch off', 'modus-security') : __('Switch on', 'modus-security')) . ': ' . $option['label']); ?>"><?php Hardening::is_on($key) ? esc_html_e('Switch off', 'modus-security') : esc_html_e('Switch on', 'modus-security'); ?></button>
                            <?php endif; ?>
                        </td>
                    </tr>
                <?php endforeach; ?>
                </tbody>
            </table>
            <?php if (Hardening::can_change('php_content') && Hardening::can_switch_on('php_content')) : ?>
                <p>
                    <label for="modus-allowed"><strong><?php esc_html_e('PHP files allowed in wp-content', 'modus-security'); ?></strong></label><br />
                    <textarea id="modus-allowed" name="allowed" rows="3" cols="40"><?php echo esc_textarea(implode("\n", Hardening::allowed_files())); ?></textarea><br />
                    <span class="description"><?php esc_html_e('One file name per line, such as ajax.php. A name is allowed in every wp-content folder except uploads when that is blocked, so list only what a plugin needs.', 'modus-security'); ?></span>
                </p>
                <p><button type="submit" class="button" name="change" value="allowed"><?php esc_html_e('Save allowed files', 'modus-security'); ?></button></p>
            <?php endif; ?>
        </form>
        <?php
    }

    private static function hardening_status($key) {
        $elsewhere = Hardening::set_elsewhere($key);
        if ($elsewhere === 'sucuri') {
            return __('Set by Sucuri', 'modus-security');
        }
        if ($elsewhere === 'other') {
            return __('Yes, set outside this plugin', 'modus-security');
        }
        if (!Hardening::is_on($key)) {
            return __('No', 'modus-security');
        }
        if (Hardening::is_missing($key)) {
            return __('No: the rules have been removed. Switch it off, then on again.', 'modus-security');
        }
        return Hardening::is_unconfirmed($key) ? __('Yes, but could not be checked', 'modus-security') : __('Yes', 'modus-security');
    }

    public static function save_hardening() {
        check_admin_referer('modus_security_hardening');
        $change = isset($_POST['change']) && is_string($_POST['change']) ? sanitize_text_field(wp_unslash($_POST['change'])) : '';
        $parts  = $change === 'allowed' ? array('allowed', 'php_content') : explode(':', $change);
        if (count($parts) !== 2 || !in_array($parts[0], array('on', 'off', 'allowed'), true) || !isset(Hardening::options()[$parts[1]]) || !Hardening::can_change($parts[1])) {
            wp_die(esc_html__('You cannot change this setting.', 'modus-security'), '', array('response' => 403));
        }

        list($what, $key) = $parts;
        $label = Hardening::options()[$key]['label'];
        if ($what === 'allowed') {
            $result = Hardening::save_allowed(isset($_POST['allowed']) && is_string($_POST['allowed']) ? sanitize_textarea_field(wp_unslash($_POST['allowed'])) : '');
            $text   = __('Allowed files saved.', 'modus-security');
        } elseif ($what === 'on') {
            $result = Hardening::switch_on($key);
            /* translators: %s: option name */
            $text = sprintf(__('Switched on: %s', 'modus-security'), $label);
        } else {
            $result = Hardening::switch_off($key);
            /* translators: %s: option name */
            $text = sprintf(__('Switched off: %s', 'modus-security'), $label);
        }

        $ok = !is_wp_error($result);
        if ($ok && $what !== 'allowed') {
            Logger::log('hardening_' . $what, array('user_id' => get_current_user_id(), 'result' => $what, 'detail' => $label));
        }
        self::finish('hardening', $ok, $ok ? $text : $result->get_error_message());
    }

    public static function log_page() {
        if (isset($_POST['modus_security_clear_log']) && current_user_can('manage_options')) {
            check_admin_referer('modus_security_clear_log');
            Logger::clear();
            echo '<div class="notice notice-success is-dismissible"><p>' . esc_html__('Security log cleared.', 'modus-security') . '</p></div>';
        }

        $per_page = 50;
        $page     = isset($_GET['paged']) ? max(1, (int) $_GET['paged']) : 1;
        $total    = Logger::count_events();
        $links    = paginate_links(array(
            'base'    => add_query_arg('paged', '%#%', admin_url('tools.php?page=modus-security-log')),
            'format'  => '',
            'current' => $page,
            'total'   => max(1, (int) ceil($total / $per_page)),
        ));
        ?>
        <div class="wrap">
            <h1><?php esc_html_e('Security Log', 'modus-security'); ?></h1>
            <p class="description"><?php
                /* translators: 1: days, 2: number of entries */
                printf(esc_html__('Entries are kept for %1$d days, up to %2$s entries.', 'modus-security'), (int) Logger::retention_days(), esc_html(number_format_i18n(Logger::max_rows())));
            ?></p>
            <table class="widefat striped">
                <thead><tr>
                    <th scope="col"><?php esc_html_e('Time', 'modus-security'); ?></th>
                    <th scope="col"><?php esc_html_e('Event', 'modus-security'); ?></th>
                    <th scope="col"><?php esc_html_e('User', 'modus-security'); ?></th>
                    <th scope="col"><?php esc_html_e('IP', 'modus-security'); ?></th>
                    <th scope="col"><?php esc_html_e('Result', 'modus-security'); ?></th>
                    <th scope="col"><?php esc_html_e('Detail', 'modus-security'); ?></th>
                </tr></thead>
                <tbody>
                <?php if (!$total) : ?>
                    <tr><td colspan="6"><?php esc_html_e('No events logged yet.', 'modus-security'); ?></td></tr>
                <?php endif; ?>
                <?php foreach (Logger::get_events($per_page, $page) as $row) : ?>
                    <tr>
                        <td><?php echo esc_html(get_date_from_gmt($row->created_at)); ?></td>
                        <td><?php echo esc_html(Logger::event_label($row->event)); ?></td>
                        <td><?php echo esc_html($row->user_login ? $row->user_login : ($row->user_id ? '#' . $row->user_id : '')); ?></td>
                        <td><?php echo esc_html((string) $row->ip); ?></td>
                        <td><?php echo esc_html((string) $row->result); ?></td>
                        <td><?php echo esc_html((string) $row->detail); ?></td>
                    </tr>
                <?php endforeach; ?>
                </tbody>
            </table>
            <?php if ($links) : ?>
                <div class="tablenav"><div class="tablenav-pages"><?php echo wp_kses_post($links); ?></div></div>
            <?php endif; ?>
            <?php if ($total) : ?>
                <form method="post" style="margin-top:20px;" onsubmit="return confirm('<?php echo esc_js(__('Clear the entire security log? This cannot be undone.', 'modus-security')); ?>');">
                    <?php wp_nonce_field('modus_security_clear_log'); ?>
                    <button type="submit" name="modus_security_clear_log" value="1" class="button"><?php esc_html_e('Clear log', 'modus-security'); ?></button>
                </form>
            <?php endif; ?>
        </div>
        <?php
    }

    public static function profile_fields($user) {
        if (!current_user_can('edit_user', $user->ID) || Two_Factor::get_secret($user->ID) === '') {
            return;
        }
        ?>
        <h2><?php esc_html_e('Two-Factor Authentication', 'modus-security'); ?></h2>
        <table class="form-table" role="presentation">
            <tr>
                <th scope="row"><?php esc_html_e('Reset 2FA', 'modus-security'); ?></th>
                <td>
                    <?php wp_nonce_field('modus_security_reset_' . $user->ID, 'modus_security_reset_nonce', false); ?>
                    <label><input type="checkbox" name="modus_security_reset" value="1" /> <?php esc_html_e('Forget this authenticator app and set up a new one at the next login', 'modus-security'); ?></label>
                </td>
            </tr>
        </table>
        <?php
    }

    public static function save_profile($user_id) {
        $nonce = isset($_POST['modus_security_reset_nonce']) ? sanitize_text_field(wp_unslash($_POST['modus_security_reset_nonce'])) : '';
        if (empty($_POST['modus_security_reset']) || !wp_verify_nonce($nonce, 'modus_security_reset_' . $user_id) || !current_user_can('edit_user', $user_id)) {
            return;
        }
        Two_Factor::reset($user_id);
        Logger::log('2fa_reset', array(
            'user_id' => $user_id,
            'result'  => 'reset',
            'detail'  => 'by ' . wp_get_current_user()->user_login,
        ));
    }
}
