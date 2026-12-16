<?php

namespace RedmeShield;

/** What to answer instead of running the application: a decoy (200) or a refusal (403 unless configured otherwise). */
final class Decision
{
    /** @var int */
    public $status;
    /** @var string */
    public $contentType;
    /** @var string */
    public $body;
    /** @var array<string,string> */
    public $headers;

    public function __construct(int $status, string $contentType, string $body, array $headers)
    {
        $this->status = $status;
        $this->contentType = $contentType;
        $this->body = $body;
        $this->headers = $headers;
    }

    /**
     * True when a GET or HEAD request says it already holds this decoy: its If-None-Match names the validator (in a
     * list, or as a weak one, or `*`), or, without If-None-Match, its If-Modified-Since is the date of the file as it
     * was sent. A static file server answers such a request with 304, without a body.
     */
    public function notModified(string $ifNoneMatch, string $ifModifiedSince = '', string $method = 'GET'): bool
    {
        $method = strtoupper($method);
        if ($this->status !== 200 || !isset($this->headers['ETag']) || ($method !== 'GET' && $method !== 'HEAD')) {
            return false;
        }
        if ($ifNoneMatch !== '') {
            if (strlen($ifNoneMatch) > 1024) {
                return false;
            }
            foreach (array_slice(explode(',', $ifNoneMatch, 17), 0, 16) as $part) {
                $v = trim($part, " \t");
                if ($v === '*') {
                    return true;
                }
                if (strncmp($v, 'W/', 2) === 0) {
                    $v = substr($v, 2);
                }
                if ($v === $this->headers['ETag']) {
                    return true;
                }
            }
            return false;
        }
        return $ifModifiedSince !== '' && trim($ifModifiedSince, " \t") === ($this->headers['Last-Modified'] ?? null);
    }
}
