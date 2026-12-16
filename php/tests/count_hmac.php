<?php
// Loaded by harness.php before any engine code runs. The engine calls hash_hmac() from its own namespace, so the
// function below is the one it finds: it counts the calls and hands them on. A test can then say how much keyed
// hashing one request cost, which does not depend on how busy the machine is (a time limit does).

namespace RedmeShield;

function hash_hmac(string $algo, string $data, string $key, bool $binary = false)
{
    \T::$hmacs++;
    return \hash_hmac($algo, $data, $key, $binary);
}
