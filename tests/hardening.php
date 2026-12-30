<?php
/**
 * Checks hardening on a real Apache server. Run by .github/workflows/test.yml:
 * wp eval-file tests/hardening.php
 */
use ModusSecurity\Hardening;

$failed = 0;
$ok     = function ($name, $pass, $extra = '') use (&$failed) {
    echo ($pass ? 'ok   ' : 'FAIL ') . $name . ($pass ? '' : ' ' . wp_json_encode($extra)) . "\n";
    $failed += $pass ? 0 : 1;
};
$get  = function ($path) {
    return wp_remote_get(home_url($path), array('redirection' => 0));
};
$code = function ($path) use ($get) {
    return wp_remote_retrieve_response_code($get($path));
};
$on   = function ($key) {
    $result = Hardening::switch_on($key);
    return is_wp_error($result) ? $result->get_error_message() : $result;
};

$uploads = WP_CONTENT_DIR . '/uploads';
wp_mkdir_p($uploads . '/2026');
foreach (array('x.php', 'x.PHP', 'x.phtml', 'x.php.jpg', '2026/y.php') as $name) {
    file_put_contents("$uploads/$name", '<?php echo "ran";');
}
file_put_contents("$uploads/photo.jpg", 'jpg');
file_put_contents(WP_CONTENT_DIR . '/plugins/ajax.php', '<?php echo "ran";');
file_put_contents(WP_CONTENT_DIR . '/plugins/other.php', '<?php echo "ran";');
$original = "# keep me\nOptions -Indexes\n";
file_put_contents("$uploads/.htaccess", $original);

$ok('PHP runs in uploads before', $code('/wp-content/uploads/x.php') === 200);
$ok('uploads on', ($r = $on('php_uploads')) === true, $r);
$ok('uploads confirmed', !Hardening::is_unconfirmed('php_uploads'));
foreach (array('x.php', 'x.PHP', 'x.phtml', 'x.php.jpg', '2026/y.php') as $name) {
    $ok("uploads blocks $name", $code("/wp-content/uploads/$name") === 403, $code("/wp-content/uploads/$name"));
}
$ok('uploads serves images', $code('/wp-content/uploads/photo.jpg') === 200);
$ok('existing rules kept', strpos(file_get_contents("$uploads/.htaccess"), $original) === 0);
$ok('no check files left', !glob("$uploads/modus-check-*") && !glob(WP_CONTENT_DIR . '/modus-check-*'));

$ok('includes on', ($r = $on('php_includes')) === true, $r);
$ok('includes blocks version.php', $code('/wp-includes/version.php') === 403);
$ok('includes serves css', $code('/wp-includes/css/dashicons.min.css') === 200);
$ok('site and login still load', $code('/') === 200 && $code('/signin/') === 200);

$ok('content on', ($r = $on('php_content')) === true, $r);
$ok('content blocks plugin PHP', $code('/wp-content/plugins/ajax.php') === 403);
$ok('allow a file', Hardening::save_allowed("ajax.php\n") === true);
$ok('allowed file runs, others do not', $code('/wp-content/plugins/ajax.php') === 200 && $code('/wp-content/plugins/other.php') === 403);
copy(WP_CONTENT_DIR . '/plugins/ajax.php', "$uploads/ajax.php");
$ok('allowed name still blocked in uploads', $code('/wp-content/uploads/ajax.php') === 403);
$ok('bad allowed name refused', is_wp_error(Hardening::save_allowed("a.php\">\nRequire all granted")) && Hardening::allowed_files() === array('ajax.php'));

foreach (array('php_uploads', 'php_includes', 'php_content') as $key) {
    $ok("$key off", Hardening::switch_off($key) === true);
}
$ok('original .htaccess restored', file_get_contents("$uploads/.htaccess") === $original);
$ok('own .htaccess files removed', !file_exists(WP_CONTENT_DIR . '/.htaccess') && !file_exists(ABSPATH . 'wp-includes/.htaccess'));

// Sucuri's own code writes the rules; ours must recognise and respect them.
SucuriScanHardening::hardenDirectory($uploads);
SucuriScanHardening::hardenDirectory(ABSPATH . 'wp-includes');
$before = file_get_contents("$uploads/.htaccess");
$ok('Sucuri uploads detected', Hardening::set_elsewhere('php_uploads') === 'sucuri');
$ok('Sucuri includes detected', Hardening::set_elsewhere('php_includes') === 'sucuri');
$ok('content still No', Hardening::set_elsewhere('php_content') === '' && !Hardening::is_on('php_content'));
$ok('ours refused, Sucuri file untouched', is_wp_error(Hardening::switch_on('php_uploads')) && file_get_contents("$uploads/.htaccess") === $before);
SucuriScanHardening::unhardenDirectory($uploads);
SucuriScanHardening::unhardenDirectory(ABSPATH . 'wp-includes');
$ok('back to No after Sucuri reverts', Hardening::set_elsewhere('php_uploads') === '');
$ok('ours works again', ($r = $on('php_uploads')) === true, $r);
SucuriScanHardening::hardenDirectory($uploads);
$ok('ours removed without touching Sucuri rules', Hardening::switch_off('php_uploads') === true && Hardening::set_elsewhere('php_uploads') === 'sucuri');
SucuriScanHardening::unhardenDirectory($uploads);

$ok('XML-RPC is No', Hardening::set_elsewhere('xmlrpc') === '');
SucuriScanOption::updateOption(':hardening_xmlrpc', 'enabled');
$ok('Sucuri XML-RPC detected', Hardening::set_elsewhere('xmlrpc') === 'sucuri');
SucuriScanOption::updateOption(':hardening_xmlrpc', 'disabled');
$ok('Sucuri version detected, ours still allowed', Hardening::set_elsewhere('version') === 'sucuri' && Hardening::can_switch_on('version'));

$ok('XML-RPC blocked', $code('/xmlrpc.php') !== 403 && $on('xmlrpc') === true && $code('/xmlrpc.php') === 403);
$version = get_bloginfo('version');
$ok('version hidden', $on('version') === true && strpos(wp_remote_retrieve_body($get('/')), "ver=$version") === false && strpos(wp_remote_retrieve_body($get('/feed/')), "v=$version") === false);
$ok('editor on', $on('file_editor') === true);

// Sucuri leaves blank lines behind when it reverts, so start from a known file.
file_put_contents("$uploads/.htaccess", $original);

// A server that ignores or rejects the rules (set up by the workflow).
foreach (array('ignores' => 'AllowOverride None', 'rejects' => 'AllowOverride FileInfo') as $kind => $directive) {
    file_put_contents('/tmp/override.conf', $directive);
    exec('sudo /usr/local/bin/reload-apache');
    $r = Hardening::switch_on('php_uploads');
    $ok("server that $kind rules is reported", is_wp_error($r) && !Hardening::is_on('php_uploads'), $r);
    $ok("server that $kind rules is left as it was", file_get_contents("$uploads/.htaccess") === $original);
}
file_put_contents('/tmp/override.conf', 'AllowOverride All');
exec('sudo /usr/local/bin/reload-apache');

$log = ModusSecurity\Logger::table();
ModusSecurity\Logger::prune();
$ok('log table works on MySQL', $GLOBALS['wpdb']->get_var("SHOW TABLES LIKE '$log'") === $log && $GLOBALS['wpdb']->last_error === '');

echo $failed ? "$failed failed\n" : "all passed\n";
exit($failed ? 1 : 0);
