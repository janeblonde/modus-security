<?php
/** Used by tests/remote.php as a must-use plugin: fakes the dashboard and what WordPress offers. */
add_filter('pre_http_request', function ($result, $args, $url) {
    if (strpos($url, 'https://wpsitters.com/') !== 0) {
        return $result;
    }
    update_option('test_last_report', $args['body'], false);
    return array('headers' => array(), 'body' => '{"ok":true}', 'cookies' => array(), 'response' => array('code' => 200, 'message' => ''));
}, 10, 3);
add_filter('pre_set_site_transient_update_plugins', function ($updates) {
    $version = get_option('test_offer');
    if ($version && is_object($updates)) {
        $updates->response['demo-plugin/demo-plugin.php'] = (object) array('slug' => 'demo-plugin', 'plugin' => 'demo-plugin/demo-plugin.php', 'new_version' => $version, 'package' => $version === 'unpaid' ? '' : "/var/www/demo-$version.zip");
        if ($version === 'unpaid') {
            $updates->response['demo-plugin/demo-plugin.php']->new_version = '9.0';
        }
    }
    return $updates;
});
