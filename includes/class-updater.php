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

    const REPO = 'janeblonde/modus-security';

    /** Last version seen, used when GitHub cannot be reached. */
    const LAST_SEEN = 'modus_security_latest';

    /** Release notes for the "View details" window. */
    const NOTES = 'modus_security_notes';

    public static function init() {
        add_filter('update_plugins_github.com', array(__CLASS__, 'check'), 10, 3);
        add_filter('plugins_api', array(__CLASS__, 'details'), 10, 3);
    }

    public static function check($update, $plugin_data, $plugin_file) {
        if ($plugin_file !== plugin_basename(MODUS_SECURITY_FILE)) {
            return $update;
        }
        // WordPress already limits how often it asks, so this is not cached.
        $version = self::latest_version($plugin_data['Version']);
        if (!$version) {
            return $update;
        }
        return array(
            'slug'         => 'modus-security',
            'version'      => $version,
            'url'          => 'https://github.com/' . self::REPO,
            'package'      => self::package($version),
            'requires_php' => '7.4',
        );
    }

    private static function package($version) {
        return 'https://github.com/' . self::REPO . '/releases/download/v' . $version . '/modus-security.zip';
    }

    /**
     * The latest release, read from where GitHub's "latest release" page
     * redirects. Unlike GitHub's API, this has no small hourly limit shared by
     * every site on the same server.
     *
     * @return string|false
     */
    private static function latest_version($installed) {
        $location = wp_remote_retrieve_header(self::head('https://github.com/' . self::REPO . '/releases/latest'), 'location');
        if (!is_string($location) || !preg_match('~/' . preg_quote(self::REPO, '~') . '/releases/tag/v(\d+\.\d+\.\d+)$~D', $location, $match)) {
            return get_site_transient(self::LAST_SEEN);
        }
        $version = $match[1];
        // Do not offer a release whose zip is missing.
        if (version_compare($version, $installed, '>') && wp_remote_retrieve_response_code(self::head(self::package($version))) !== 302) {
            return false;
        }
        set_site_transient(self::LAST_SEEN, $version, DAY_IN_SECONDS);
        return $version;
    }

    private static function head($url) {
        return wp_remote_head($url, array('timeout' => 10, 'redirection' => 0, 'user-agent' => self::user_agent()));
    }

    /** WordPress's default would send the site's address. */
    private static function user_agent() {
        return 'modus-security-updater';
    }

    /** Content of the "View details" window. */
    public static function details($result, $action, $args) {
        if ($action !== 'plugin_information' || !isset($args->slug) || $args->slug !== 'modus-security') {
            return $result;
        }
        $release = self::notes();
        if (!$release) {
            return $result;
        }
        return (object) array(
            'name'          => 'Modus Security',
            'slug'          => 'modus-security',
            'version'       => $release['version'],
            'author'        => '<a href="https://modus.ie">Modus</a>',
            'homepage'      => 'https://github.com/' . self::REPO,
            'download_link' => self::package($release['version']),
            'sections'      => array('changelog' => wpautop(esc_html($release['notes']))),
        );
    }

    /** @return array|false version and notes of the latest release */
    private static function notes() {
        $notes = get_site_transient(self::NOTES);
        if (is_array($notes)) {
            return $notes;
        }
        $response = wp_remote_get('https://api.github.com/repos/' . self::REPO . '/releases/latest', array(
            'timeout'    => 10,
            'user-agent' => self::user_agent(),
            'headers'    => array('Accept' => 'application/vnd.github+json'),
        ));
        $data = json_decode(wp_remote_retrieve_body($response), true);
        if (wp_remote_retrieve_response_code($response) !== 200 || !isset($data['tag_name'])) {
            return false;
        }
        $notes = array('version' => ltrim($data['tag_name'], 'v'), 'notes' => isset($data['body']) ? (string) $data['body'] : '');
        set_site_transient(self::NOTES, $notes, 10 * MINUTE_IN_SECONDS);
        return $notes;
    }
}
