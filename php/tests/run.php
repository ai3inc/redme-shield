<?php
if (PHP_SAPI !== 'cli' && PHP_SAPI !== 'phpdbg') {
    http_response_code(404);
    exit; // development file: does nothing when requested through a web server
}
putenv('REDME_SHIELD_QUIET=1');
foreach (array_keys(getenv()) as $k) {
    if (strncmp($k, 'REDME_SHIELD_', 13) === 0 && $k !== 'REDME_SHIELD_QUIET') {
        putenv($k);
    }
}
// Everything the tests leave behind (state directories, failure markers) goes into one directory that is removed.
// (PHP remembers the temporary directory at its first use, so it is not asked before TMPDIR is set.)
$scratch = rtrim(getenv('TMPDIR') ?: '/tmp', '/') . '/rms-tests-' . bin2hex(random_bytes(6));
mkdir($scratch, 0700);
putenv('TMPDIR=' . $scratch);
require __DIR__ . '/harness.php';
// A run that ends before the summary (a test, or something a test loaded, called exit) is a failed run.
$finished = false;
register_shutdown_function(static function () use (&$finished, $scratch): void {
    if (!$finished) {
        fwrite(STDERR, "not ok - the test run ended before it was finished\n");
        rm_rf($scratch);
        exit(1);
    }
});
foreach (glob(__DIR__ . '/test_*.php') as $f) {
    require $f;
}
$failed = T::run();
$finished = true;
rm_rf($scratch);
exit($failed);
