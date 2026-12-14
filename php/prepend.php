<?php
// Redme Shield for classic PHP — one line at the top of a request:
//
//   php.ini / .user.ini :  auto_prepend_file = /path/to/vendor/ai3inc/redme-shield/php/prepend.php
//   index.php           :  require __DIR__ . '/../vendor/ai3inc/redme-shield/php/prepend.php';
//   wp-config.php       :  require '/path/to/vendor/ai3inc/redme-shield/php/prepend.php';   (first line after <?php)
//
// Settings come from REDME_SHIELD_* environment variables, or from the file `redme-shield init` writes: name it with
//   define('REDME_SHIELD_CONFIG', '/path/outside/the/web/root/redme-shield.config.php');   (before the line above)
//
// Probes are answered here; every other request continues untouched. Nothing happens on the command line, when this
// file itself is requested through the web server, or on a PHP older than 7.4 (which can still read this file).
if (!defined('PHP_VERSION_ID') || PHP_VERSION_ID < 70400) {
    return;
}
if (isset($_SERVER['SCRIPT_FILENAME']) && is_string($_SERVER['SCRIPT_FILENAME']) && substr($_SERVER['SCRIPT_FILENAME'], -11) === 'prepend.php' && @realpath($_SERVER['SCRIPT_FILENAME']) === __FILE__ && PHP_SAPI !== 'cli') {
    return; // requested directly through the web server: nothing to protect, nothing to do
}
if (!class_exists('RedmeShield\\Shield', false)) {
    require_once __DIR__ . '/autoload.php';
}
\RedmeShield\Runtime::boot();
