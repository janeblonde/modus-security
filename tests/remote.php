<?php
/** Checks updates asked for by the dashboard, over real web requests. Run by .github/workflows/test.yml with wp eval-file. */
use ModusSecurity\Logger;
use ModusSecurity\Monitor;
use ModusSecurity\Remote;

$failed = 0;
$ok     = function ($name, $pass, $extra = '') use (&$failed) {
    echo ($pass ? 'ok   ' : 'FAIL ') . $name . ($pass ? '' : ' ' . wp_json_encode($extra)) . "\n";
    $failed += $pass ? 0 : 1;
};
$key  = 'wps_' . str_repeat('b2', 20);
$demo = 'demo-plugin/demo-plugin.php';
$time = time() - 60;
$ask  = function (array $fields, $message, $signing_key = null, $url = null) use (&$time, $key) {
    $time++;
    $first          = key($fields);
    $fields[$first] = (string) $time;
    $fields['modus_signature'] = hash_hmac('sha256', sprintf($message, $time), hash('sha256', $signing_key ?: $key));
    $response = wp_remote_post($url ?: Remote::endpoint(), array('timeout' => 120, 'body' => $fields + array('action' => Remote::AJAX_ACTION)));
    wp_cache_flush();
    return is_wp_error($response) ? $response->get_error_message() : (json_decode(wp_remote_retrieve_body($response), true) ?: wp_remote_retrieve_body($response));
};
$update = function ($type, $item, $signing_key = null) use ($ask) {
    return $ask(array('modus_update' => '', 'modus_type' => $type, 'modus_item' => $item), "update|%d|$type|$item", $signing_key);
};
// WordPress answers requests it does not know with 0 or nothing.
$ignored = function ($answer) {
    return $answer === '' || $answer === '0';
};
$version = function () use ($demo) {
    return get_plugin_data(WP_PLUGIN_DIR . '/' . $demo, false, false)['Version'];
};

$ok('connects', Monitor::connect($key) === true);
$report = json_decode(get_option('test_last_report'), true);
$ok('report says updates are possible', $report['blocked'] === '' && $report['endpoint'] === admin_url('admin-ajax.php'), $report['blocked']);
$items = array_column($report['plugins'], null, 'item');
$ok('report names files and sources', $items['modus-security/modus-security.php']['elsewhere'] === true && $items['sucuri-scanner/sucuri.php']['elsewhere'] === false, $items);

$ok('unsigned request ignored', $ignored($update('plugin', $demo, 'wps_wrong')) && $version() === '1.0');
$answer = $update('plugin', $demo);
$ok('nothing installed unless WordPress offers it', $answer['error'] === 'not_offered' && $version() === '1.0', $answer);
$answer = $update('plugin', 'missing/missing.php');
$ok('missing plugin explained', $answer['error'] === 'not_installed', $answer);
$answer = $update('core', 'wordpress');
$ok('other kinds refused', $answer['error'] === 'not_installed', $answer);

update_option('test_offer', 'unpaid');
$answer = $update('plugin', $demo);
$ok('missing licence explained', $answer['error'] === 'no_package', $answer);

update_option('test_offer', '1.1');
$answer = $ask(array('modus_refresh' => ''), 'refresh|%d');
$report = json_decode(get_option('test_last_report'), true);
$ok('refresh finds a new update', $answer === array('ok' => true) && in_array($demo, array_column($report['updates'], 'item'), true), $report['updates']);
$answer = $update('plugin', $demo);
$ok('update installed and site tested', $answer === array('ok' => true, 'version' => '1.1', 'checked' => true) && $version() === '1.1', $answer);
$ok('plugin still active', is_plugin_active($demo));

update_option('test_offer', '1.2');
$answer = $update('plugin', $demo);
$ok('broken update undone', $answer['error'] === 'undone' && $version() === '1.1', $answer);
$ok('site loads and plugin still active', wp_remote_retrieve_response_code(wp_remote_get(home_url('/'))) === 200 && is_plugin_active($demo));
$ok('no maintenance page or lock left', !file_exists(ABSPATH . '.maintenance') && get_option('auto_updater.lock') === false && get_option(Remote::LOCK . '.lock') === false);
delete_option('test_offer');

$answer = $update('theme', 'twentytwentyfour');
$ok('theme updated from WordPress.org', !empty($answer['ok']) && version_compare($answer['version'], '1.0', '>'), $answer);
$log = array_filter(Logger::get_events(50, 1), function ($row) { return $row->event === 'remote_update'; });
$ok('updates are in the security log', count($log) === 5, array_column($log, 'detail'));

$old = $time - 5;
$response = wp_remote_post(Remote::endpoint(), array('body' => array('action' => Remote::AJAX_ACTION, 'modus_refresh' => (string) $old, 'modus_signature' => hash_hmac('sha256', "refresh|$old", hash('sha256', $key)))));
$ok('used request refused', $ignored(wp_remote_retrieve_body($response)), wp_remote_retrieve_body($response));
$answer = $ask(array('modus_refresh' => ''), 'refresh|%d', null, home_url('/'));
$ok('address used by 1.5.0 still works', $answer === array('ok' => true), $answer);

update_option('modus_security_settings', array('remote_updates' => 0));
$answer = $update('plugin', $demo);
$ok('can be switched off', $answer['error'] === 'off', $answer);
delete_option('modus_security_settings');
Monitor::disconnect();
$ok('ignored once disconnected', $ignored($update('plugin', $demo)) && $version() === '1.1');

echo $failed ? "$failed failed\n" : "all passed\n";
exit($failed ? 1 : 0);
