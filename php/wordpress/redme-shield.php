<?php
/**
 * Plugin Name: Redme Shield
 * Description: Answers vulnerability scanners with decoys and quarantines them. WordPress's own paths (login, admin, REST API, cron, uploads) and existing files are never decoys.
 * Version: 6.4.1
 * Author: AI3 Inc.
 * License: MIT
 *
 * Must-use plugin: copy this file to wp-content/mu-plugins/ and put the engine (the `php` directory of the
 * redme-shield package) at wp-content/mu-plugins/redme-shield/, or define REDME_SHIELD_PATH in wp-config.php.
 * `vendor/bin/redme-shield wordpress-install` does both.
 */
// Written so that any PHP can read it: on a PHP older than 7.4 the plugin does nothing.
if (!defined('ABSPATH') || !defined('PHP_VERSION_ID') || PHP_VERSION_ID < 70400) {
    return;
}
function redme_shield_mu_load()
{
    $candidates = array(
        defined('REDME_SHIELD_PATH') ? (string) constant('REDME_SHIELD_PATH') : '',
        __DIR__ . '/redme-shield',
        dirname(ABSPATH) . '/vendor/ai3inc/redme-shield/php',
        ABSPATH . 'vendor/ai3inc/redme-shield/php',
    );
    foreach ($candidates as $dir) {
        if ($dir !== '' && is_file($dir . '/prepend.php')) {
            require_once $dir . '/prepend.php';
            return;
        }
    }
}
redme_shield_mu_load();
