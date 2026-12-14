<?php

namespace RedmeShield\Store;

/**
 * Where the engine keeps what must outlive one request: quarantined addresses, the installation seed when none was
 * configured, counters, and (when paired) the lists received from the rule server. PHP starts every request with
 * empty memory, so without a store nothing a request learns would reach the next one.
 *
 * Values are JSON-encodable scalars and arrays. Every method may fail by throwing; the engine treats any failure as
 * "nothing stored" and lets the request through.
 */
interface StoreInterface
{
    /** @return mixed|null the value, or null when the key is absent or has expired */
    public function get(string $key);

    /** @param mixed $value  @param int $ttlS seconds to keep the value; 0 = until deleted */
    public function set(string $key, $value, int $ttlS = 0): void;

    public function delete(string $key): void;

    /**
     * Read-modify-write. $fn receives the current value (or null) and returns the new one (null = delete the key).
     * Implementations serialise concurrent updates of one key as well as they can; a lost update is tolerated.
     *
     * @return mixed|null what $fn returned
     */
    public function update(string $key, callable $fn, int $ttlS = 0);

    /** Removes expired entries. Returns ['kept' => int, 'removed' => int]. */
    public function gc(): array;

    /** A short name for doctor and stats(): 'memory' or 'file' (or the name of a store of your own). */
    public function name(): string;
}
