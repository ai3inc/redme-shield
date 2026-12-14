<?php
// Loads the engine without Composer (plain PHP, WordPress, auto_prepend_file). With Composer, use vendor/autoload.php.
// Requested directly, or read by a PHP older than 7.4, this file does nothing.
if (!defined('PHP_VERSION_ID') || PHP_VERSION_ID < 70400) {
    return;
}
spl_autoload_register(static function ($class) {
    if (strncmp($class, 'RedmeShield\\', 12) !== 0) {
        return;
    }
    $file = __DIR__ . '/src/' . str_replace('\\', '/', substr($class, 12)) . '.php';
    if (is_file($file)) {
        require $file;
    }
});
