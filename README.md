# Modus Security

A WordPress plugin that protects logins and keeps a record of what happened.

- **Two-factor login.** Every user sets up an authenticator app at their next login.
- **Login lockout.** Three failed passwords in 20 minutes block that username and IP address for 20 minutes.
- **Private login address.** Log in at `/signin`. Direct visits to `wp-login.php` and `wp-admin` go to the homepage.
- **REST API control.** Visitors who are not logged in are blocked from the whole REST API, or only from the user list.
- **Security log.** Logins, failures, lockouts and 2FA changes, under Tools > Security Log.

Requires WordPress 5.8 and PHP 7.4 or later.

## Install

1. Download `modus-security.zip` from the [latest release](https://github.com/janeblonde/modus-security/releases/latest).
2. In WordPress, go to Plugins > Add New > Upload Plugin, then install and activate it.
3. Bookmark `yoursite.com/signin`.

New releases appear on the normal WordPress Plugins screen.

## Replacing the older Modus plugins

Activating Modus Security copies the data from "Simple 2FA with Google Authenticator", then deactivates it and "Block access to REST API". Users keep their existing authenticator codes. The old plugins can then be deleted.

## Settings

Go to Settings > Modus Security to switch each feature on or off and change the login address.

By default the whole REST API is blocked for visitors. Some contact forms and shop checkouts need it. If one stops working, choose "Block only the user list".

## Locked out?

- **Lost phone:** another administrator can tick "Reset 2FA" on your user profile.
- **No other administrator:** add `define('MODUS_SECURITY_DISABLE', true);` to `wp-config.php`, log in at `wp-login.php`, reset 2FA on your profile, then remove the line.

## Things to know

- 2FA applies to logins through the WordPress login page. Application passwords skip 2FA by design, so remove any you don't use. Normal passwords don't work over XML-RPC while 2FA is on.
- Hiding the login page keeps bots away but isn't a secret: some WordPress pages, such as password reset, still link to it.
- The log stores usernames and IP addresses for 30 days, which may need a mention in your privacy policy.
- To find updates, the plugin asks GitHub for the latest release. It sends no information about your site.

## For developers

Filters: `modus_security_login_slug`, `modus_security_max_attempts`, `modus_security_window_seconds`, `modus_security_lockout_seconds`, `modus_security_client_ip`, `modus_security_log_retention_days`, `modus_security_log_max_rows`. The older `modus_hlm_*` and `simple_2fa_log_*` filters still work.

The `modus_security_event` action fires after each logged event, with the stored row.

To publish a release, update the version in `modus-security.php` (the header and the constant) and `CHANGELOG.md`, then push a matching tag such as `v1.0.1`. GitHub Actions builds the zip.

Licensed under GPL v2 or later. Includes [qrcode-generator](https://github.com/kazuhikoarase/qrcode-generator) (MIT).
