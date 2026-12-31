# Changelog

## 1.9.0

- The dashboard can show the code of a file that the scan reported, so that you can check a file you don't recognise. It can't ask for any other file, or for wp-config.php.
- Must-use plugins that don't say what they are, and unknown PHP files beside WordPress, now count as suspicious until someone has checked them.
- The file scan finds code that steals passwords at login, code that saves what a visitor sends and then runs it, and disguised server commands. The first two were found on a real hacked site.

## 1.8.0

- Can keep access and error logs for the site and send them to the WP Sitters dashboard every few minutes, so they survive if the site is hacked. It also notes PHP files that are opened without WordPress. Off until you switch it on under Settings > Modus Security, and only for connected sites. It tests itself first and takes itself out again if the site doesn't load.
- Form contents, cookies and passwords are never recorded. Reset keys and similar secrets are removed from page addresses.
- The file scan no longer reports log files that quote an attack.

## 1.7.0

- Scans the site's files every day for signs of a hack, and when you choose "Scan now". WordPress and plugins from WordPress.org are compared with the fingerprints WordPress.org publishes. Paid plugins, themes and must-use plugins are checked for changes that did not come with an update. PHP files in uploads and code typical of hacks are reported wherever they are found.
- The scan only looks. It never changes or deletes a file. Results are under Settings > Modus Security, where you can also switch it off, and in the WP Sitters dashboard if the site is connected. File contents are never sent.

## 1.6.0

- The WP Sitters dashboard can install plugin and theme updates on a connected site. Only updates that WordPress offers on that site can be installed. If a new version stops the site from loading, the old one is put back (WordPress 6.6 or later). Switch this off under Settings > Modus Security.
- Refresh in the dashboard also looks for new updates, including from makers of paid plugins.

## 1.5.0

- The WP Sitters dashboard can ask a connected site to report straight away. Each request is signed, and it cannot change anything on the site.

## 1.4.0

- Dashboard reports list every installed theme and must-use plugin, and whether each plugin and theme is active.

## 1.3.0

- Can report to the WP Sitters dashboard, so several sites can be watched in one place. Nothing is sent until you paste a connection key under Settings > Modus Security.

## 1.2.0

- Looks for WordPress, plugin and theme updates every hour instead of every 12 hours. It does not install them. You can switch this off under Settings > Modus Security.
- "Check again" under Dashboard > Updates finds a new Modus Security release straight away.

## 1.1.0

New hardening options under Settings > Modus Security. Each is off until you switch it on:

- Block PHP in uploads, wp-includes and wp-content, with a list of files to allow.
- Turn off the plugin and theme editor.
- Turn off XML-RPC.
- Hide the WordPress version on public pages.

Each option shows Yes, No or Set by Sucuri. Sucuri's own settings are left alone.

## 1.0.0

First release. Combines "Simple 2FA with Google Authenticator" 1.6.1 and "Block access to REST API" 1.0.

New:

- Settings page to switch each feature on or off and change the login address.
- Option to block only the REST API user list.
- Updates through the WordPress Plugins screen.
- "Use a different account" link on the 2FA step.
- `MODUS_SECURITY_DISABLE` recovery switch.

Improved over the older plugins:

- The lockout treats a username and its email address as the same account, and lasts exactly as long as stated.
- The private login address is linked from fewer public pages.
- The setup QR code stays the same after a mistyped code.
- Public forms that post to `admin-post.php` work for visitors.
- Works with plain permalinks and with WordPress in its own folder.

Changed:

- The QR code script is bundled instead of loaded from a third-party server.
- New 2FA secrets are 160 bits instead of 80.
- The plugin version is no longer shown on the login page.
