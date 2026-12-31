# Modus Security

A WordPress plugin that protects logins and keeps a record of what happened.

- **Two-factor login.** Every user sets up an authenticator app at their next login.
- **Login lockout.** Three failed passwords in 20 minutes block that username and IP address for 20 minutes.
- **Private login address.** Log in at `/signin`. Direct visits to `wp-login.php` and `wp-admin` go to the homepage.
- **REST API control.** Visitors who are not logged in are blocked from the whole REST API, or only from the user list.
- **Hardening.** Optional switches to block PHP in folders where it shouldn't run, turn off the file editor and XML-RPC, and hide the WordPress version.
- **Hourly update checks.** WordPress, plugin and theme updates show up within about an hour instead of 12.
- **File scan.** Checks the site's files every day for signs of a hack.
- **Access and error logs.** Optional. Records requests and PHP errors and keeps them in the WP Sitters dashboard.
- **Dashboard reports.** Optional. Sends the log, versions and waiting updates to the WP Sitters dashboard.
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

## Hardening

These options are off until you switch them on under Settings > Modus Security. Switch them on one at a time and check the site after each.

The three PHP blocks add rules to an `.htaccess` file in that folder. The plugin then requests real files to check that PHP is blocked and everything else still loads. If the server ignores the rules, as nginx does, or doesn't accept them, the plugin removes them and says so.

Each option shows Yes, No or Set by Sucuri. Where Sucuri already provides the protection, Modus Security leaves it alone and you change it in Sucuri. Sucuri's folder rules keep working even if its plugin is removed.

If a plugin stops working after you block PHP in wp-content, add the file it needs to the allowed list.

## File scan

The scan runs once a day, and when you choose "Scan now" under Settings > Modus Security. It reports:

- WordPress files, and files of plugins from WordPress.org, that differ from the originals, using the fingerprints WordPress.org publishes
- PHP files that don't belong in WordPress's own folders or in those plugins
- PHP files in uploads, unless they do nothing
- paid plugins, themes, must-use plugins and `wp-config.php` that changed without an update. The first scan records how they are, so it can't tell if they had been changed before that.
- code typical of hacks, such as disguised code or commands taken from a visitor

It only looks, and never changes or deletes a file. Some results have an ordinary reason, so check before deleting anything. A clean result is a good sign but not proof: the scan doesn't look in the database, and someone in full control of a site could tamper with the scan itself.

It runs in short steps in the background, so on a quiet site it can take a while to finish.

## WP Sitters dashboard

This is off until you connect the site, and it needs a connection key from the owner of the dashboard. Paste the key under Settings > Modus Security and choose Connect.

A connected site reports every hour, and within a few minutes of a security event. It sends:

- the security log, including usernames and IP addresses
- which Modus Security features are on
- WordPress and PHP versions, installed plugins and themes, and any updates waiting
- the results of the file scan: file names, reasons and fingerprints. If you choose "View code" in the dashboard, the site also sends the code of that one file. Only files the scan reported can be viewed, never wp-config.php, and the dashboard does not keep the code

Reports go over HTTPS. The dashboard can ask the site for three things, and each request is signed:

- **Refresh:** look for updates and report straight away.
- **Scan:** run the file scan now.
- **Update:** install a plugin or theme update. The site installs it only if WordPress already offers it there, from its usual source. If the new version stops the site from loading, the old one is put back (WordPress 6.6 or later). Untick "Dashboard updates" on the settings page to refuse these.

It cannot log in to the site or change anything else on it. Disconnect at any time on the same page.

## Access and error logs

Off until you switch it on under Settings > Modus Security, on a connected site. It records every request that runs PHP, including files that are not part of WordPress, and PHP errors. The logs are sent to the dashboard every few minutes and kept there for 90 days, so someone who breaks into the site can't erase what has been sent.

It notes the time, IP address, page address, response code, duration, browser and referring page. It never records form contents, cookies or passwords, and it removes reset keys, similar secrets and email addresses from page addresses. IP addresses are personal data, so mention the logs in the site's privacy policy.

Things to know:

- Images, other static files and cached pages don't run PHP, so they are not recorded. The host's own access log is still the most complete.
- It uses PHP's `auto_prepend_file` setting, through `.htaccess` or `.user.ini` in the WordPress folder. If something else uses that setting, such as the Wordfence firewall, it changes nothing and says so.
- **Switch it off before you copy or move the site to another server.** The setting names a file by its full path, and PHP fails on every page if that file isn't there. If a copy doesn't load, remove the "Modus Security recorder" lines from `.htaccess` or `.user.ini`.

## Locked out?

- **Lost phone:** another administrator can tick "Reset 2FA" on your user profile.
- **No other administrator:** add `define('MODUS_SECURITY_DISABLE', true);` to `wp-config.php`, log in at `wp-login.php`, reset 2FA on your profile, then remove the line.
- **Site broken by a PHP block:** delete the lines between `# BEGIN Modus Security` and `# END Modus Security` in the `.htaccess` file in that folder. `MODUS_SECURITY_DISABLE` does not remove them.

## Things to know

- 2FA applies to logins through the WordPress login page. Application passwords skip 2FA by design, so remove any you don't use. Normal passwords don't work over XML-RPC while 2FA is on.
- Hiding the login page keeps bots away but isn't a secret: some WordPress pages, such as password reset, still link to it.
- The log stores usernames and IP addresses for 30 days, which may need a mention in your privacy policy.
- If the site is connected to the dashboard, the log is also kept there for 30 days.
- Hourly checks and reports need WordPress's scheduled tasks to run. On a quiet or heavily cached site they run late unless the server triggers `wp-cron.php` itself.
- To find its own updates, the plugin asks GitHub for the latest release. That request sends no information about your site.

## For developers

Filters: `modus_security_login_slug`, `modus_security_max_attempts`, `modus_security_window_seconds`, `modus_security_lockout_seconds`, `modus_security_client_ip`, `modus_security_log_retention_days`, `modus_security_log_max_rows`. The older `modus_hlm_*` and `simple_2fa_log_*` filters still work.

`modus_security_monitor_endpoint` changes where reports are sent.

The `modus_security_event` action fires after each logged event, with the stored row.

To publish a release, update the version in `modus-security.php` (the header and the constant) and `CHANGELOG.md`, then push a matching tag such as `v1.0.1`. GitHub Actions builds the zip.

Licensed under GPL v2 or later. Includes [qrcode-generator](https://github.com/kazuhikoarase/qrcode-generator) (MIT).
