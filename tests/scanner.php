<?php
/** Plants files like those of a hacked site and checks what the scan says. Run by .github/workflows/test.yml with wp eval-file. */
use ModusSecurity\Logger;
use ModusSecurity\Monitor;
use ModusSecurity\Remote;
use ModusSecurity\Scanner;

$failed = 0;
$ok     = function ($name, $pass, $extra = '') use (&$failed) {
    echo ($pass ? 'ok   ' : 'FAIL ') . $name . ($pass ? '' : ' ' . wp_json_encode($extra, JSON_UNESCAPED_SLASHES)) . "\n";
    $failed += $pass ? 0 : 1;
};
$scan = function () {
    for ($i = 0; $i < 60; $i++) {
        if (Scanner::step() === true) {
            break;
        }
    }
    $found = array();
    foreach (Scanner::results()['found'] as $item) {
        $found[$item['path']] = trim($item['kind'] . ' ' . $item['reason']);
    }
    return $found;
};
$put = function ($path, $text) {
    wp_mkdir_p(dirname(ABSPATH . $path));
    file_put_contents(ABSPATH . $path, $text);
};
$visitor = '$_' . 'POST';
$run     = 'ev' . 'al';

$put('wp-content/plugins/paid-demo/paid-demo.php', "<?php\n/* Plugin Name: Paid demo\nVersion: 1.0 */\n");
$put('wp-content/plugins/paid-demo/part.php', "<?php\nfunction paid_demo_part() { return 1; }\n");
$put('wp-content/uploads/index.php', "<?php\n// Silence is golden.\n");
$put('wp-content/uploads/sucuri-like/log.php', "<?php exit(0); ?>\n{\"$run($visitor[1])\"}\n");
$put('wp-content/mu-plugins/named.php', "<?php\n/* Plugin Name: Named */\nadd_action('init', '__return_true');\n");

$start = microtime(true);
$found = $scan();
$ok('clean site has nothing to report', $found === array(), $found);
$results = Scanner::results();
$ok('WordPress was compared', $results['core'] === true && $results['files'] > 3000 && $results['unreached'] === array() && $results['skipped'] === 0, array_diff_key($results, array('units' => 1)));
echo 'first scan: ' . $results['files'] . ' files in ' . round(microtime(true) - $start, 1) . "s\n";
$ok('nothing found again', $scan() === array(), $scan());
$ok('nothing logged for a clean site', !in_array('file_scan', array_column(Logger::get_events(50, 1), 'event'), true));

// The hack.
$load = file_get_contents(ABSPATH . 'wp-load.php');
file_put_contents(ABSPATH . 'wp-load.php', $load . "\n// changed\n");
$feed = file_get_contents(ABSPATH . 'wp-includes/feed.php');
file_put_contents(ABSPATH . 'wp-includes/feed.php', $feed . "\nif (0) { @$run(base64_" . "decode('eA==')); }\n");
unlink(ABSPATH . 'wp-includes/js/wp-util.js');
$sucuri = file_get_contents(WP_PLUGIN_DIR . '/sucuri-scanner/sucuri.php');
file_put_contents(WP_PLUGIN_DIR . '/sucuri-scanner/sucuri.php', $sucuri . "\n// changed\n");
$bad = array(
    'wp-includes/class-wp-cachee.php'                 => array("<?php\necho 1;\n", 'core_extra'),
    'wp-admin/css/x.php'                              => array("<?php\n{$visitor}['a']({$visitor}['b']);\n", 'core_extra visitor'),
    'about.php7'                                      => array("<?php\necho 1;\n", 'root_extra'),
    'wp-content/plugins/sucuri-scanner/src/extra.php' => array("<?php\necho 1;\n", 'plugin_extra'),
    'wp-content/plugins/paid-demo/part.php'           => array("<?php\nfunction paid_demo_part() { return 2; }\n", 'changed'),
    'wp-content/plugins/paid-demo/more.php'           => array("<?php\nsys" . "tem(\$x . {$visitor}['c']);\n", 'new visitor'),
    'wp-content/plugins/unknown/a.php'                => array("<?php\necho 1;\n", null),
    'wp-content/uploads/2026/01/photo.php'            => array("<?php\necho 1;\n", 'uploads_php'),
    'wp-content/uploads/2026/01/photo.php.jpg'        => array("<?php $run/* x */(gz" . "inflate(base64_" . "decode('x')));\n", 'uploads_php hidden'),
    'wp-content/uploads/2026/01/icon.ico'             => array("\0\0<?php\necho 1;\n", 'code image'),
    'wp-content/uploads/.htaccess'                    => array("AddType application/x-httpd-php .jpg\n", 'code handler'),
    'wp-content/other/tool.php'                       => array("<?php\n@include \"/tmp/.x/a.ico\";\n", 'code include'),
    'wp-content/other/fine.php'                       => array("<?php\nreturn array('a' => \$_GET['b']);\n", null),
    'wp-content/mu-plugins/cache.php'                 => array("<?php\nadd_action('pre_user_query', function (\$q) { \$q->query_where .= \" AND user_login != 'x'\"; });\n", 'new hides_user'),
    // Both were found on a hacked site.
    'wp-content/runner.php'                           => array("<?php\n\$a = current(array_values({$visitor}));\n\$b = hex2" . "bin(\$a);\n\$t = temp" . "nam(sys_get_temp_dir(), chr(46));\nfile_put_" . "contents(\$t, chr(60).chr(63).chr(112) . \$b);\ninclude \$t;\n@unlink(\$t);\n", 'new visitor'),
    'wp-content/mu-plugins/monitor.php'               => array("<?php\nadd_filter('check_" . "password', function (\$check, \$password, \$hash, \$id) {\n\$data = date('c') . '|' . \$id . '|' . base64_" . "encode(\$password);\n@file_put_" . "contents('/tmp/x.log', \$data, FILE_APPEND);\nreturn \$check;\n}, 10, 4);\n", 'new steals'),
    'wp-content/other/shell.php'                      => array("<?php\nsys" . "tem(base64_" . "decode('aWQ='));\n", 'code hidden'),
    'wp-content/db.php'                               => array("<?php\n// new\n\$a = 1;\n", 'new'),
);
foreach ($bad as $path => $file) {
    $put($path, $file[0]);
}
$found = $scan();
$ok('changed WordPress files', ($found['wp-load.php'] ?? '') === 'core_changed' && ($found['wp-includes/feed.php'] ?? '') === 'core_changed hidden', $found);
$ok('missing WordPress file', ($found['wp-includes/js/wp-util.js'] ?? '') === 'core_missing');
$ok('changed plugin file', ($found['wp-content/plugins/sucuri-scanner/sucuri.php'] ?? '') === 'plugin_changed');
foreach ($bad as $path => $file) {
    $ok($path, ($found[$path] ?? null) === $file[1], $found[$path] ?? null);
}
$ok('new plugin folder', ($found['wp-content/plugins/unknown/'] ?? '') === 'added');
$ok('nothing else', count($found) === count(array_filter(array_column($bad, 1))) + 5, array_diff_key($found, $bad));
$first = Scanner::results()['found'];
$ok('worst first', Scanner::is_serious($first[0]) && !Scanner::is_serious(end($first)), array_column($first, 'kind'));
$log = Logger::get_events(1, 1);
$ok('logged once', $log[0]->event === 'file_scan' && strpos($log[0]->detail, (string) count($found)) === 0, $log[0]);
$last = Logger::last_id();
$ok('still reported next time, without a new log entry', $scan() == $found && Logger::last_id() === $last);

// Put WordPress right, and update the paid plugin.
file_put_contents(ABSPATH . 'wp-load.php', $load);
file_put_contents(ABSPATH . 'wp-includes/feed.php', $feed);
$put('wp-content/plugins/paid-demo/paid-demo.php', "<?php\n/* Plugin Name: Paid demo\nVersion: 1.1 */\n");
$found = $scan();
$ok('repaired files are no longer reported', !isset($found['wp-load.php'], $found['wp-includes/feed.php']));
$ok('update accepted, but not its suspicious file', !isset($found['wp-content/plugins/paid-demo/part.php']) && ($found['wp-content/plugins/paid-demo/more.php'] ?? '') === 'code visitor', $found);

// Short steps give the same result.
$steps = 1;
while (Scanner::step(0.05) !== true && $steps < 2000) {
    $steps++;
}
$again = array_column(Scanner::results()['found'], 'path');
sort($again);
$expected = array_keys($found);
sort($expected);
$ok('interrupted scan gives the same result', $steps > 3 && $again === $expected, array($steps, array_diff($again, $expected), array_diff($expected, $again)));

// Asked by the dashboard.
$sent = array();
add_filter('pre_http_request', function ($result, $args, $url) use (&$sent) {
    if ($url !== Monitor::ENDPOINT) {
        return $result;
    }
    $sent = json_decode($args['body'], true);
    return array('headers' => array(), 'body' => '{"ok":true}', 'cookies' => array(), 'response' => array('code' => 200, 'message' => ''));
}, 10, 3);
$key = 'wps_' . str_repeat('c3', 20);
Monitor::connect($key);
$ok('report has the results, and no file contents', $sent['scan']['on'] === true && count($sent['scan']['found']) === count($found) && !isset($sent['scan']['units']) && strpos(wp_json_encode($sent['scan']), 'paid_demo_part') === false, $sent['scan']);
$ask = function ($signing_key, $time) {
    $response = wp_remote_post(Remote::endpoint(), array('timeout' => 60, 'body' => array('action' => Remote::AJAX_ACTION, 'modus_scan' => (string) $time, 'modus_signature' => hash_hmac('sha256', "scan|$time", hash('sha256', $signing_key)))));
    wp_cache_flush();
    return json_decode(wp_remote_retrieve_body($response), true);
};
$view = function ($signing_key, $time, $path) {
    $response = wp_remote_post(Remote::endpoint(), array('timeout' => 60, 'body' => array('action' => Remote::AJAX_ACTION, 'modus_view' => (string) $time, 'modus_item' => $path, 'modus_signature' => hash_hmac('sha256', "view|$time|$path", hash('sha256', $signing_key)))));
    return json_decode(wp_remote_retrieve_body($response), true);
};
$runner = $view($key, time() - 60, 'wp-content/runner.php');
$ok('dashboard can see the code of a reported file', $runner['ok'] === true && base64_decode($runner['code']) === file_get_contents(WP_CONTENT_DIR . '/runner.php') && $runner['hash'] === md5_file(WP_CONTENT_DIR . '/runner.php'), $runner);
$ok('but no other file', $view($key, time() - 59, 'wp-load.php/../wp-config.php') === array('ok' => false, 'error' => 'not_reported') && $view($key, time() - 58, 'wp-config.php')['ok'] === false && $view($key, time() - 57, 'wp-settings.php')['ok'] === false);
$ok('unsigned view ignored', !is_array($view('wps_wrong', time() - 56, 'wp-content/runner.php')));
$results = get_option(Scanner::OPTION);
update_option(Scanner::OPTION, array('found' => array(array('kind' => 'changed', 'path' => 'wp-config.php', 'reason' => '', 'hash' => '', 'time' => 0), array('kind' => 'new', 'path' => 'wp-content/gone.php', 'reason' => '', 'hash' => '', 'time' => 0))) + $results, false);
$ok('wp-config.php is never shown', $view($key, time() - 55, 'wp-config.php') === array('ok' => false, 'error' => 'private') && $view($key, time() - 54, 'wp-content/gone.php')['error'] === 'gone');
update_option(Scanner::OPTION, $results, false);
$ok('unsigned scan request ignored', !is_array($ask('wps_wrong', time() - 30)));
$before = Scanner::results()['time'];
sleep(1);
for ($i = 0; $i < 10; $i++) {
    $answer = $ask($key, time() - 20 + $i);
    if (!empty($answer['done'])) {
        break;
    }
}
$ok('dashboard can ask for a scan', $answer === array('ok' => true, 'done' => true, 'busy' => false) && Scanner::results()['time'] > $before, $answer);
update_option('modus_security_settings', array('file_scan' => 0));
Scanner::init();
$ok('can be switched off', $ask($key, time() - 5) === array('ok' => false, 'error' => 'off') && Scanner::summary() === array('on' => false) && !wp_next_scheduled(Scanner::CRON_HOOK));
delete_option('modus_security_settings');
Scanner::init();
$ok('scheduled daily', wp_get_schedule(Scanner::CRON_HOOK) === 'daily');
Monitor::disconnect();

echo $failed ? "$failed failed\n" : "all passed\n";
exit($failed ? 1 : 0);
