<?php
/** Checks the access and error logs over the web. Run by .github/workflows/test.yml with wp eval-file, once for each web server. */
use ModusSecurity\Monitor;
use ModusSecurity\Recorder;
use ModusSecurity\Scanner;

$failed = 0;
$ok     = function ($name, $pass, $extra = '') use (&$failed) {
    echo ($pass ? 'ok   ' : 'FAIL ') . $name . ($pass ? '' : ' ' . wp_json_encode($extra, JSON_UNESCAPED_SLASHES)) . "\n";
    $failed += $pass ? 0 : 1;
};
$apache  = getenv('RULE') === 'htaccess';
$file    = ABSPATH . ($apache ? '.htaccess' : '.user.ini');
$content = function () use ($file) {
    clearstatcache();
    return is_file($file) ? file_get_contents($file) : null;
};
$get = function ($path, $args = array()) {
    $response = wp_remote_request(home_url($path), $args + array('timeout' => 30, 'redirection' => 0, 'user-agent' => 'test-browser'));
    return is_wp_error($response) ? $response->get_error_message() : wp_remote_retrieve_response_code($response);
};
// Servers that use .user.ini notice a change after a moment.
$settle = function () use ($apache) {
    sleep($apache ? 0 : 4);
};
$leftovers = function () {
    return glob(ABSPATH . 'modus-check-*');
};

// The dashboard's side.
$lines = array();
$raw   = '';
$down  = false;
$sends = 0;
add_filter('pre_http_request', function ($result, $args, $url) use (&$lines, &$raw, &$down, &$sends) {
    if ($url !== Recorder::ENDPOINT) {
        return $result;
    }
    $sends++;
    if ($down) {
        return new WP_Error('down', 'down');
    }
    $raw .= $text = gzdecode($args['body']);
    $lines = array_merge($lines, array_filter(array_map(function ($line) {
        return json_decode($line, true);
    }, explode("\n", $text))));
    return array('headers' => array(), 'body' => $args['headers']['X-Modus-Site'] === home_url('/') && $args['headers']['X-Modus-Key'] !== '' ? '{"ok":true}' : '', 'cookies' => array(), 'response' => array('code' => 200, 'message' => ''));
}, 20, 3);
$find = function ($text, $kind = 'a') use (&$lines) {
    return array_values(array_filter($lines, function ($line) use ($text, $kind) {
        return $line['k'] === $kind && strpos($line['uri'], $text) !== false;
    }));
};

Monitor::disconnect();
$before = $content();
$result = Recorder::switch_on();
$ok('needs the dashboard', is_wp_error($result) && $content() === $before);
Monitor::connect('wps_' . str_repeat('d4', 20));
$ok('off until switched on', Recorder::status()['state'] === 'off' && !wp_next_scheduled(Recorder::CRON_HOOK));

// Servers where it cannot work.
if ($apache) {
    $allow = file_get_contents('/tmp/override.conf');
    file_put_contents('/tmp/override.conf', "AllowOverride FileInfo\n");
    exec('sudo /usr/local/bin/reload-apache');
    $result = Recorder::switch_on();
    $ok('server that refuses the setting', is_wp_error($result) && $content() === $before && !Recorder::is_on() && $get('/') === 200 && !$leftovers(), $result);
    file_put_contents('/tmp/override.conf', $allow);
    exec('sudo /usr/local/bin/reload-apache');
}
// Not in /tmp, because Apache has its own.
file_put_contents('/var/www/other.php', "<?php\n");
file_put_contents($file, ($apache ? 'php_value auto_prepend_file /var/www/other.php' : 'auto_prepend_file = /var/www/other.php') . "\n" . $before);
$settle();
$mine   = $content();
$result = Recorder::switch_on();
$ok('another tool using the setting is left alone', is_wp_error($result) && strpos($result->get_error_message(), 'Another tool') !== false && $content() === $mine, $result);
$before === null ? unlink($file) : file_put_contents($file, $before);
$settle();

// A site that breaks when recorded.
$breaker = WPMU_PLUGIN_DIR . '/breaker.php';
file_put_contents($breaker, "<?php\nif (defined('MODUS_RECORDER')) { throw new Exception('broken on purpose'); }\n");
$result = Recorder::switch_on();
unlink($breaker);
$ok('taken out again if the site breaks', is_wp_error($result) && strpos($result->get_error_message(), 'taken out') !== false && $content() === $before && !Recorder::is_on(), array($result, $content()));
$settle();
$ok('and the site still loads', $get('/') === 200);
$ok('failed attempts leave no log', !glob(WP_CONTENT_DIR . '/modus-recorder/log-*'));

$plain = microtime(true);
for ($i = 0; $i < 40; $i++) {
    $get('/license-check.php');
}
$plain = microtime(true) - $plain;

$result = Recorder::switch_on();
$ok('switches on', $result === true && Recorder::status()['state'] === 'on', $result);
$ok('keeps what was in the file', strpos($content(), 'auto_prepend_file') !== false && substr($content(), strlen($content()) - strlen((string) $before)) === (string) $before, $content());
$ok('no test folders left', !$leftovers(), $leftovers());
$ok('sent every five minutes', wp_get_schedule(Recorder::CRON_HOOK) === 'modus_security_five');
$settle();

// Requests like those of a break-in.
$put = function ($path, $text) {
    wp_mkdir_p(dirname(ABSPATH . $path));
    file_put_contents(ABSPATH . $path, $text);
};
$put('wp-content/uploads/planted.php', "<?php\nhttp_response_code(202);\necho 'x';\n");
$put('wp-content/uploads/early.php', "<?php\necho 'x';\nexit;\n");
$put('wp-content/uploads/fatal.php', "<?php\nfunction a(\$b) { missing_function(\$b); }\na('PRIVATE-ARGUMENT');\n");
$put('wp-content/uploads/warns.php', "<?php\nfor (\$i = 0; \$i < 9; \$i++) { file_get_contents('/tmp/not-there'); }\n@file_get_contents('/tmp/hushed');\n");
$put('wp-content/uploads/memory.php', "<?php\nini_set('memory_limit', '8M');\n\$a = str_repeat('x', 50000000);\n");
$codes = array(
    $get('/?ordinary=1'), $get('/no-such-page/'), $get('/wp-content/uploads/planted.php?cmd=<?php%20id'), $get('/wp-content/uploads/early.php'),
    $get('/wp-content/uploads/fatal.php'), $get('/wp-content/uploads/warns.php'), $get('/wp-content/uploads/memory.php'),
    $get('/wp-login.php', array('method' => 'POST', 'body' => array('log' => 'someone', 'pwd' => 'PRIVATE-PASSWORD'), 'headers' => array('Cookie' => 'c=PRIVATE-COOKIE', 'Authorization' => 'Basic PRIVATE-HEADER'))),
    $get('/wp-login.php?action=rp&key=PRIVATE-KEY&login=PRIVATE-LOGIN', array('headers' => array('Referer' => home_url('/?reset_token=PRIVATE-TOKEN&page=2')))),
    $get('/?email=someone@PRIVATE.test&keyword=shoes&author=1&x=someone%40PRIVATE.test'),
);
// The sign-in page has moved to its private address, and WordPress tidies the last address.
$ok('pages answer as before', $codes === array(200, 404, 202, 200, 500, 200, 500, 302, 302, 301), $codes);

$down = true;
Recorder::run();
$ok('kept when the dashboard is down', Recorder::status()['waiting'] === 1 && Recorder::status()['error'] !== '' && $lines === array(), Recorder::status());
$get('/?while-down=1');
$down = false;
Recorder::run();
$ok('sent once it is back', Recorder::status()['waiting'] === 0 && Recorder::status()['error'] === '' && count($find('while-down')) === 1 && count($find('ordinary=1')) === 1, Recorder::status());
$ok('every request', count($find('planted.php')) === 1 && $find('planted.php')[0]['s'] === 202 && $find('no-such-page')[0]['s'] === 404 && count($find('early.php')) === 1, $lines);
$row = $find('planted.php')[0];
$ok('with the details', $row['file'] === 'wp-content/uploads/planted.php' && $row['m'] === 'GET' && $row['ua'] === 'test-browser' && in_array($row['ip'], array('127.0.0.1', '::1'), true) && abs($row['t'] - time()) < 120, $row);
$fatal = $find('fatal.php', 'e');
$ok('fatal error', count($fatal) === 1 && strpos($fatal[0]['text'], 'missing_function') !== false && $fatal[0]['file'] === 'wp-content/uploads/fatal.php' && $fatal[0]['line'] === 2 && $find('fatal.php')[0]['s'] === 500, $fatal);
$ok('warning once, hushed ones never', count($find('warns.php', 'e')) === 1 && strpos($raw, 'hushed') === false, $find('warns.php', 'e'));
$ok('out of memory', count($find('memory.php', 'e')) === 1 && count($find('memory.php')) === 1, $find('memory.php', 'e'));
$post = array_values(array_filter($find('wp-login.php'), function ($line) {
    return $line['m'] === 'POST';
}));
$ok('sign-in noted', count($post) === 1 && $post[0]['len'] > 0, $post);
$ok('nothing private', strpos($raw, 'PRIVATE') === false, preg_grep('/PRIVATE/', explode("\n", $raw)));
$ok('ordinary words kept', strpos($raw, 'keyword=shoes&author=1') !== false && strpos($raw, 'action=rp&key=[removed]&login=[removed]') !== false && strpos($raw, 'page=2') !== false, $find('author=1'));
$ok('no live PHP in the log', strpos(str_replace('<?php exit; ?>', '', $raw), '<?') === false);

// The log itself, while it waits.
$get('/?attack=ev' . 'al(base64_' . 'decode($_' . 'POST[1]))');
$logs = glob(WP_CONTENT_DIR . '/modus-recorder/log-*.php');
$ok('log cannot be read from outside', count($logs) === 1 && strpos(wp_remote_retrieve_body(wp_remote_get(content_url('/modus-recorder/' . basename($logs[0])))), 'attack') === false);
foreach (array('planted', 'early', 'fatal', 'warns', 'memory') as $name) {
    unlink(ABSPATH . "wp-content/uploads/$name.php");
}
for ($i = 0; $i < 60 && Scanner::step() !== true; $i++);
$found = array_filter(array_column(Scanner::results()['found'], 'path'), function ($path) {
    return strpos($path, 'modus-recorder') !== false || $path === '.htaccess' || $path === '.user.ini';
});
$ok('file scan does not mistake it for a hack', !$found, Scanner::results()['found']);

// Large logs go in parts, and a log that cannot be sent stops growing.
Recorder::run();
$lines = array();
$sends = 0;
$big   = '';
for ($i = 0; $i < 25000; $i++) {
    $big .= '{"k":"a","uri":"/big/' . $i . '","pad":"' . str_repeat('x', 100) . "\"}\n";
}
file_put_contents($logs[0], "<?php exit; ?>\n" . $big);
Recorder::run();
$ok('large log arrives whole', $sends > 1 && count($find('/big/')) === 25000 && count(array_unique(array_column($find('/big/'), 'uri'))) === 25000, array($sends, count($find('/big/'))));
file_put_contents($logs[0], str_repeat("x\n", 5300000));
clearstatcache();
$size = filesize($logs[0]);
$get('/?full=1');
clearstatcache();
$ok('a full log stops growing', filesize($logs[0]) === $size && $get('/') === 200);
unlink($logs[0]);

$recorded = microtime(true);
for ($i = 0; $i < 40; $i++) {
    $get('/license-check.php');
}
echo 'each request: ' . round($plain / 40 * 1000, 1) . 'ms before, ' . round((microtime(true) - $recorded) / 40 * 1000, 1) . "ms recorded\n";

// Taken away by someone else, then repaired.
$with = $content();
$before === null ? unlink($file) : file_put_contents($file, $before);
$ok('notices if the setting is removed', Recorder::status()['state'] === 'missing');
$settle();
$ok('repairs it', Recorder::switch_on() === true && $content() === $with && Recorder::status()['state'] === 'on', $content());

// Deactivating and activating the plugin.
Recorder::on_deactivate();
$ok('deactivating stops it', $content() === $before && !wp_next_scheduled(Recorder::CRON_HOOK) && !glob(WP_CONTENT_DIR . '/modus-recorder/log-*'), $content());
$ok('site loads straight away', $get('/') === 200);
$settle();
Recorder::on_activate();
$ok('activating brings it back', $content() === $with && Recorder::status()['state'] === 'on', $content());

$settle();
$get('/?last-one=1');
$lines = array();
Monitor::disconnect();
$ok('disconnecting sends the rest and switches it off', count($find('last-one')) === 1 && Recorder::status()['state'] === 'off' && $content() === $before, $content());
$ok('site loads with the setting still remembered', $get('/') === 200);
$settle();
$get('/?after=1');
$ok('nothing recorded after that', !glob(WP_CONTENT_DIR . '/modus-recorder/log-*') && !glob(WP_CONTENT_DIR . '/modus-recorder/out-*'));

echo $failed ? "$failed failed\n" : "all passed\n";
exit($failed ? 1 : 0);
