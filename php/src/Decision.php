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

    /** True when the client already holds this decoy (If-None-Match equals its ETag): answer 304 without a body. */
    public function notModified(string $ifNoneMatch): bool
    {
        return isset($this->headers['ETag']) && $ifNoneMatch !== '' && $ifNoneMatch === $this->headers['ETag'];
    }
}
