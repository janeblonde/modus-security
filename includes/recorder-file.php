<?php
/*
 * Modus Security recorder. PHP runs this before every PHP file on the site and
 * it notes each request and PHP error, like a server's access and error logs.
 * It never records form contents, cookies or passwords.
 *
 * To stop it by hand: remove the "Modus Security recorder" lines from .htaccess
 * or .user.ini in the WordPress folder. Keep this file for at least five more
 * minutes, because PHP remembers the setting and fails without it.
 */
if (PHP_SAPI !== 'cli' && !defined('MODUS_RECORDER')) {
    define('MODUS_RECORDER', '%VERSION%');
    call_user_func(static function () {
        $log     = '%LOG%';
        $root    = '%ROOT%';
        $start   = microtime(true);
        $request = $_SERVER;
        $errors  = array();
        // Lets a request that ran out of memory still be noted.
        $reserve = str_repeat(' ', 65536);

        $clean = static function ($text, $length) {
            $text = is_string($text) ? substr($text, 0, 8000) : '';
            // Blank out anything in an address that could be a secret or an email address.
            $text = preg_replace('/((?:[?&;]|%26|%3F)[^=&;?]{0,100}?(?:pass|pwd|key(?!word)|token|secret|auth(?!or)|nonce|otp|login|mail|session|sig|code|hash)[^=&;?]{0,100}?(?:=|%3D))(?:(?!%26)[^&;\s])*/i', '$1[removed]', $text);
            $text = preg_replace('/[\w.+-]+(?:@|%40)[\w-]+(?:\.[\w-]+)+/', '[email]', (string) $text);
            return substr((string) $text, 0, $length);
        };
        $short = static function ($path) use ($root) {
            $path = str_replace('\\', '/', (string) $path);
            return strpos($path, $root) === 0 ? substr($path, strlen($root)) : $path;
        };
        $note = static function ($type, $message, $file, $line) use (&$errors, $clean, $short) {
            $id = $file . ':' . $line;
            if (count($errors) < 20 && !isset($errors[$id])) {
                // Later lines are a list of calls, which can hold private values.
                $first       = strtok(str_replace("\r", "\n", (string) $message), "\n");
                $errors[$id] = array('k' => 'e', 'type' => (int) $type, 'text' => $clean($first, 500), 'file' => substr($short($file), 0, 300), 'line' => (int) $line);
            }
        };

        // Returning false lets PHP and WordPress deal with the error as usual.
        set_error_handler(static function ($type, $message, $file = '', $line = 0) use ($note) {
            if (error_reporting() & $type) {
                $note($type, $message, $file, $line);
            }
            return false;
        }, E_WARNING | E_USER_WARNING | E_USER_ERROR | E_RECOVERABLE_ERROR);

        register_shutdown_function(static function () use ($log, $start, $request, &$errors, &$reserve, $clean, $short, $note) {
            $reserve = null;
            // PHP can keep running a remembered copy of this file after it is switched off.
            clearstatcache();
            if (!is_file(dirname($log) . '/on')) {
                return;
            }
            $status  = (int) http_response_code();
            $last    = error_get_last();
            if ($last && in_array($last['type'], array(E_ERROR, E_PARSE, E_CORE_ERROR, E_COMPILE_ERROR, E_USER_ERROR, E_RECOVERABLE_ERROR), true)) {
                $note($last['type'], $last['message'], $last['file'], $last['line']);
                $status = $status === 200 && !headers_sent() ? 500 : $status;
            }
            $get   = static function ($name) use ($request) {
                return isset($request[$name]) && is_string($request[$name]) ? $request[$name] : '';
            };
            $base  = array('t' => (int) $start, 'ip' => substr($get('REMOTE_ADDR'), 0, 45), 'cf' => substr($get('HTTP_CF_CONNECTING_IP'), 0, 45), 'xff' => substr($get('HTTP_X_FORWARDED_FOR'), 0, 100));
            $uri   = $clean($get('REQUEST_URI'), 1000);
            $flags = JSON_PARTIAL_OUTPUT_ON_ERROR | JSON_UNESCAPED_SLASHES | (defined('JSON_INVALID_UTF8_SUBSTITUTE') ? JSON_INVALID_UTF8_SUBSTITUTE : 0);
            $lines = json_encode(array('k' => 'a') + $base + array(
                'm'    => substr($get('REQUEST_METHOD'), 0, 10),
                'host' => substr($get('HTTP_HOST'), 0, 200),
                'uri'  => $uri,
                's'    => $status,
                'ms'   => (int) round((microtime(true) - $start) * 1000),
                'ua'   => substr($get('HTTP_USER_AGENT'), 0, 300),
                'ref'  => $clean($get('HTTP_REFERER'), 500),
                'file' => substr($short($get('SCRIPT_FILENAME')), 0, 300),
                'len'  => (int) $get('CONTENT_LENGTH'),
            ), $flags | JSON_HEX_TAG) . "\n";
            foreach ($errors as $error) {
                $lines .= json_encode($error + $base + array('uri' => $uri), $flags | JSON_HEX_TAG) . "\n";
            }
            // If the logs cannot be sent for a long time, stop rather than fill the disk.
            clearstatcache(true, $log);
            $size = @filesize($log);
            if ($size === false) {
                // The first line keeps the log private even if someone finds its address.
                $lines = "<?php exit; ?>\n" . $lines;
            }
            if ($size === false || $size < 10485760) {
                @file_put_contents($log, $lines, FILE_APPEND);
            }
        });
    });
}
