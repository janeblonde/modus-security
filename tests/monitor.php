<?php
/** Checks dashboard reports, with the dashboard's side faked. Run by .github/workflows/test.yml with wp eval-file. */
use ModusSecurity\Hardening;
use ModusSecurity\Logger;
use ModusSecurity\Monitor;
use ModusSecurity\Remote;

$failed = 0;
$ok     = function ($name, $pass, $extra = '') use (&$failed) {
    echo ($pass ? 'ok   ' : 'FAIL ') . $name . ($pass ? '' : ' ' . wp_json_encode($extra)) . "\n";
    $failed += $pass ? 0 : 1;
};
$sent  = array();
$reply = array(200, '{"ok":true}');
add_filter('pre_http_request', function ($result, $args, $url) use (&$sent, &$reply) {
    if ($url !== Monitor::ENDPOINT) {
        return $result;
    }
    $sent[] = array('key' => $args['headers']['X-Modus-Key'], 'agent' => $args['user-agent']) + json_decode($args['body'], true);
    return $reply === null ? new WP_Error('down', 'down') : array('headers' => array(), 'body' => $reply[1], 'cookies' => array(), 'response' => array('code' => $reply[0], 'message' => ''));
}, 10, 3);
$key = 'wps_' . str_repeat('a1', 20);

Monitor::disconnect();
Monitor::init();
Logger::clear();
Logger::log('login_failed', array('user_login' => 'before'));
Monitor::run();
$ok('nothing sent without a key', $sent === array() && !wp_next_scheduled(Monitor::CRON_HOOK) && !wp_next_scheduled(Monitor::SOON_HOOK));
$ok('bad key refused', is_wp_error(Monitor::connect('nonsense')) && !Monitor::is_connected() && $sent === array());

Hardening::switch_on('xmlrpc');
$ok('connects', Monitor::connect(" $key\n") === true && Monitor::is_connected());
$ok('sends the key and address', $sent[0]['key'] === $key && $sent[0]['url'] === home_url('/'));
$ok('sends existing log entries', count($sent[0]['events']) === 1 && $sent[0]['events'][0]['user'] === 'before', $sent[0]['events']);
$ok('sends versions', $sent[0]['wp'] === get_bloginfo('version') && $sent[0]['version'] === MODUS_SECURITY_VERSION && count($sent[0]['plugins']) >= 1);
$ok('sends settings and hardening', $sent[0]['settings']['two_factor_enabled'] === true && $sent[0]['hardening']['xmlrpc'] === 'on', $sent[0]);
$statuses = array_column($sent[0]['themes'], 'status', 'name');
$ok('sends every theme and which is active', count($sent[0]['themes']) === count(wp_get_themes()) && $statuses[wp_get_theme()->get('Name')] === 'active' && count(array_keys($statuses, 'active', true)) === 1, $sent[0]['themes']);
$statuses = array_column($sent[0]['plugins'], 'status', 'name');
$ok('sends plugin status', $statuses['Modus Security'] === 'active' && in_array('inactive', $statuses, true), $sent[0]['plugins']);
wp_mkdir_p(WPMU_PLUGIN_DIR);
$mu = WPMU_PLUGIN_DIR . '/modus-test-only.php';
file_put_contents($mu, "<?php\n/* Plugin Name: Always on */\n");
$sent = array();
Monitor::run();
unlink($mu);
$ok('sends must-use plugins', array_column($sent[0]['plugins'], 'status', 'name')['Always on'] === 'must_use', $sent[0]['plugins']);
Monitor::init();
$ok('hourly task scheduled', wp_get_schedule(Monitor::CRON_HOOK) === 'hourly');

Logger::log('lockout', array('user_login' => 'admin'));
Logger::log('lockout', array('user_login' => 'admin'));
$ok('an event brings a report forward', wp_next_scheduled(Monitor::SOON_HOOK) <= time() + 61 && wp_next_scheduled(Monitor::SOON_HOOK));
$reply = null;
$ok('failure noticed', is_wp_error(Monitor::run()) && Monitor::status()['error'] !== '' && Monitor::is_connected());
$reply = array(503, '<html>challenge</html>');
$ok('odd answer is a failure', is_wp_error(Monitor::run()));
$reply = array(200, '{"ok":true}');
$sent  = array();
Monitor::run();
$ok('entries sent after a failure', count($sent[0]['events']) === 2 && Monitor::status()['error'] === '', $sent[0]['events']);
Monitor::run();
$ok('entries sent only once', $sent[1]['events'] === array());

$ask = function ($time, $signing_key) {
    $_POST = array('modus_refresh' => (string) $time, 'modus_signature' => hash_hmac('sha256', 'refresh|' . $time, hash('sha256', $signing_key)));
    $die   = function () { return function () { throw new Exception('answered'); }; };
    add_filter('wp_doing_ajax', '__return_true');
    add_filter('wp_die_ajax_handler', $die);
    ob_start();
    try {
        Remote::answer();
    } catch (Exception $e) {
        unset($e);
    }
    $output = ob_get_clean();
    remove_filter('wp_doing_ajax', '__return_true');
    remove_filter('wp_die_ajax_handler', $die);
    $_POST = array();
    return $output;
};
$now  = time();
$sent = array();
$ok('refresh with the wrong key ignored', $ask($now, 'wps_other') === '' && $sent === array());
$ok('old refresh ignored', $ask($now - 400, $key) === '' && $sent === array());
$ok('refresh sends a report', $ask($now, $key) === '{"ok":true}' && count($sent) === 1, $sent);
$ok('same refresh works once', $ask($now, $key) === '' && count($sent) === 1);
$reply = null;
$ok('refresh says when the report fails', $ask($now + 1, $key) === '{"ok":false}');
$reply = array(200, '{"ok":true}');
Monitor::run();
$_POST = array('modus_refresh' => array('x'), 'modus_signature' => array());
Remote::answer();
$_POST = array();
$ok('odd refresh ignored', true);

global $wpdb;
$rows = implode(',', array_fill(0, 1200, "('" . gmdate('Y-m-d H:i:s') . "', 'login_failed')"));
$wpdb->query('INSERT INTO ' . Logger::table() . " (created_at, event) VALUES $rows");
$sent = array();
Monitor::run();
$ok('large log sent in parts', array_map(function ($report) { return count($report['events']); }, $sent) === array(500, 500, 200));

Logger::clear();
$wpdb->query('ALTER TABLE ' . Logger::table() . ' AUTO_INCREMENT = 1');
Logger::log('login_success', array('user_login' => 'renumbered'));
$sent = array();
Monitor::run();
$ok('works after the log is renumbered', count($sent[0]['events']) === 1, $sent[0]['events']);

$plugin  = plugin_basename(MODUS_SECURITY_FILE);
$before  = get_site_transient('update_plugins');
$updates = is_object($before) ? clone $before : new stdClass();
$updates->response = array($plugin => (object) array('new_version' => '99.0', 'plugin' => $plugin));
set_site_transient('update_plugins', $updates);
$sent = array();
Monitor::run();
$ok('waiting update reported', in_array('99.0', array_column($sent[0]['updates'], 'to'), true), $sent[0]['updates']);
set_site_transient('update_plugins', $before);

foreach (array('unknown_key' => 401, 'other_site' => 409) as $error => $code) {
    Monitor::disconnect();
    $reply = array($code, '{"ok":false,"error":"' . $error . '"}');
    $ok("refused key not kept: $error", is_wp_error(Monitor::connect($key)) && !Monitor::is_connected());
}
$reply = null;
$ok('unreachable dashboard keeps the key', is_wp_error(Monitor::connect($key)) && Monitor::is_connected());
Monitor::disconnect();
$sent = array();
Monitor::run();
Monitor::init();
$ok('disconnecting stops everything', $sent === array() && !wp_next_scheduled(Monitor::CRON_HOOK) && get_option(Monitor::OPTION_KEY) === false);

echo $failed ? "$failed failed\n" : "all passed\n";
exit($failed ? 1 : 0);
