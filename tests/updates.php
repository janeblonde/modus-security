<?php
/** Checks update checking. Run by .github/workflows/test.yml with wp eval-file. */
use ModusSecurity\Update_Checker;
use ModusSecurity\Updater;

$failed = 0;
$ok     = function ($name, $pass, $extra = '') use (&$failed) {
    echo ($pass ? 'ok   ' : 'FAIL ') . $name . ($pass ? '' : ' ' . wp_json_encode($extra)) . "\n";
    $failed += $pass ? 0 : 1;
};
$file = plugin_basename(MODUS_SECURITY_FILE);

// Against the real GitHub and wordpress.org.
$real = Updater::check(false, array('Version' => '1.0.0'), $file);
$ok('finds the real latest release', is_array($real) && version_compare($real['version'], '1.1.0', '>='), $real);
$ok('its zip can be downloaded', wp_remote_retrieve_response_code(wp_remote_get($real['package'])) === 200);

$ok('hourly task scheduled', wp_get_schedule(Update_Checker::CRON_HOOK) === 'hourly');
$old = get_site_transient('update_plugins') ?: new stdClass();
$old->last_checked = time() - 600;
set_site_transient('update_plugins', $old);
set_site_transient('update_themes', (object) array('last_checked' => time() - 600, 'checked' => array()));
wp_update_plugins();
$ok('WordPress alone skips a recent check', get_site_transient('update_plugins')->last_checked < time() - 500);

$installs = 0;
add_action('wp_maybe_auto_update', function () use (&$installs) {
    $installs += has_action('wp_maybe_auto_update', 'wp_maybe_auto_update') === false ? 0 : 1;
}, 1);
add_filter('wp_doing_cron', '__return_true');
do_action(Update_Checker::CRON_HOOK);
$ok('hourly task checks plugins', Update_Checker::last_checked() > time() - 60);
$ok('hourly task checks themes', get_site_transient('update_themes')->last_checked > time() - 60);
$ok('hourly task checks WordPress', get_site_transient('update_core')->last_checked > time() - 60);
$ok('hourly task installs nothing', $installs === 0);
$ok('WordPress can still install automatically', has_action('wp_maybe_auto_update', 'wp_maybe_auto_update') !== false);

// Both tasks due at once, as happens on quiet sites: WordPress must still install.
wp_clear_scheduled_hook('wp_version_check');
wp_schedule_event(time() - 5, 'twicedaily', 'wp_version_check');
$core               = get_site_transient('update_core');
$core->last_checked = time() - 600;
set_site_transient('update_core', $core);
remove_action('wp_maybe_auto_update', 'wp_maybe_auto_update'); // Count the attempt without really updating.
$attempts = 0;
add_action('wp_maybe_auto_update', function () use (&$attempts) {
    $attempts++;
});
do_action(Update_Checker::CRON_HOOK);
$ok('hourly task leaves a due WordPress run alone', $attempts === 0 && get_site_transient('update_core')->last_checked < time() - 500);
do_action('wp_version_check');
$ok('WordPress still starts automatic updates', $attempts === 1, $attempts);
remove_filter('wp_doing_cron', '__return_true');

// Pretend GitHub has something newer.
$github = array('tag' => 'v9.9.9', 'zip' => 302);
add_filter('pre_http_request', function ($result, $args, $url) use (&$github) {
    if (strpos($url, 'https://github.com/') !== 0) {
        return $result;
    }
    if ($github === null) {
        return new WP_Error('down', 'down');
    }
    $latest = substr($url, -7) === '/latest';
    return array(
        'headers'  => $latest ? array('location' => 'https://github.com/janeblonde/modus-security/releases/tag/' . $github['tag']) : array(),
        'body'     => '',
        'cookies'  => array(),
        'response' => array('code' => $latest ? 302 : $github['zip'], 'message' => ''),
    );
}, 10, 3);
$offered = function () use ($file) {
    Update_Checker::run();
    $updates = get_site_transient('update_plugins');
    return isset($updates->response[$file]) ? $updates->response[$file]->new_version : null;
};
$ok('new release offered at once', $offered() === '9.9.9');
$github = null;
$ok('still offered while GitHub is down', $offered() === '9.9.9');
$github = array('tag' => 'v9.9.10', 'zip' => 404);
$ok('release without a zip not offered', $offered() === null);
$github = array('tag' => 'v9.9.9-beta"><script>', 'zip' => 302);
delete_site_transient(Updater::LAST_SEEN);
$ok('odd version ignored', $offered() === null);

update_option('modus_security_settings', array('hourly_updates' => 0));
Update_Checker::init();
$ok('switching off removes the task', !wp_next_scheduled(Update_Checker::CRON_HOOK));
delete_option('modus_security_settings');
Update_Checker::init();
$ok('switching on restores it', (bool) wp_next_scheduled(Update_Checker::CRON_HOOK));

echo $failed ? "$failed failed\n" : "all passed\n";
exit($failed ? 1 : 0);
