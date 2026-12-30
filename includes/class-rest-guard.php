<?php
namespace ModusSecurity;

use WP_Error;

if (!defined('ABSPATH')) {
    exit;
}

/** Limits what visitors who are not logged in can read from the REST API. */
class Rest_Guard {

    public static function init() {
        if (Settings::get('rest_mode') === 'users') {
            add_filter('rest_pre_dispatch', array(__CLASS__, 'block_users'), 10, 3);
        } else {
            add_filter('rest_authentication_errors', array(__CLASS__, 'block_all'), 99);
        }
    }

    public static function block_all($result) {
        return is_wp_error($result) || is_user_logged_in() ? $result : self::error();
    }

    public static function block_users($result, $server, $request) {
        if (!is_user_logged_in() && preg_match('~^/wp/v2/users(/|$)~i', $request->get_route())) {
            return self::error();
        }
        return $result;
    }

    private static function error() {
        return new WP_Error(
            'rest_disabled',
            __('The WordPress REST API is only available to logged-in users on this site.', 'modus-security'),
            array('status' => rest_authorization_required_code())
        );
    }
}
