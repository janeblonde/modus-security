<?php
namespace ModusSecurity;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * Offers new GitHub releases through the normal WordPress update screens.
 * WordPress calls this because of the "Update URI" plugin header.
 */
class Updater {

    const REPO  = 'janeblonde/modus-security';
    const CACHE = 'modus_security_release';

    public static function init() {
        add_filter('update_plugins_github.com', array(__CLASS__, 'check'), 10, 3);
        add_filter('plugins_api', array(__CLASS__, 'details'), 10, 3);
    }

    public static function check($update, $plugin_data, $plugin_file) {
        if ($plugin_file !== plugin_basename(MODUS_SECURITY_FILE)) {
            return $update;
        }
        $release = self::latest();
        if (!$release) {
            return $update;
        }
        return array(
            'slug'         => 'modus-security',
            'version'      => $release['version'],
            'url'          => 'https://github.com/' . self::REPO,
            'package'      => $release['package'],
            'requires_php' => '7.4',
        );
    }

    /** Content of the "View details" window. */
    public static function details($result, $action, $args) {
        if ($action !== 'plugin_information' || !isset($args->slug) || $args->slug !== 'modus-security') {
            return $result;
        }
        $release = self::latest();
        if (!$release) {
            return $result;
        }
        return (object) array(
            'name'          => 'Modus Security',
            'slug'          => 'modus-security',
            'version'       => $release['version'],
            'author'        => '<a href="https://modus.ie">Modus</a>',
            'homepage'      => 'https://github.com/' . self::REPO,
            'download_link' => $release['package'],
            'sections'      => array('changelog' => wpautop(esc_html($release['notes']))),
        );
    }

    /** @return array|false version, package and notes of the latest release */
    private static function latest() {
        $cached = get_site_transient(self::CACHE);
        if (is_array($cached)) {
            return $cached ? $cached : false;
        }

        $found    = array();
        $response = wp_remote_get('https://api.github.com/repos/' . self::REPO . '/releases/latest', array(
            'timeout'    => 10,
            'user-agent' => 'modus-security-updater', // The default would send the site's address.
            'headers'    => array('Accept' => 'application/vnd.github+json'),
        ));
        if (wp_remote_retrieve_response_code($response) === 200) {
            $data   = json_decode(wp_remote_retrieve_body($response), true);
            $prefix = 'https://github.com/' . self::REPO . '/releases/download/';
            foreach (isset($data['assets']) ? (array) $data['assets'] : array() as $asset) {
                if ($asset['name'] === 'modus-security.zip' && strpos($asset['browser_download_url'], $prefix) === 0) {
                    $found = array(
                        'version' => ltrim($data['tag_name'], 'v'),
                        'package' => $asset['browser_download_url'],
                        'notes'   => (string) $data['body'],
                    );
                }
            }
        }
        // Remember failures too, to stay within GitHub's hourly request limit.
        set_site_transient(self::CACHE, $found, $found ? 6 * HOUR_IN_SECONDS : HOUR_IN_SECONDS);
        return $found ? $found : false;
    }
}
