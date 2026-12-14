<?php

namespace RedmeShield\Laravel;

use RedmeShield\Shield;

/** Global Laravel middleware. The service provider puts it first in the stack; nothing needs to be registered by hand. */
final class Middleware
{
    private $shield;

    public function __construct(Shield $shield)
    {
        $this->shield = $shield;
    }

    public function handle($request, \Closure $next)
    {
        $ctx = null;
        try {
            [$dec, $ctx] = $this->shield->handle($request->server->all());
            if ($dec !== null) {
                if ($dec->notModified((string) ($ctx['inm'] ?? ''))) {
                    return new \Illuminate\Http\Response('', 304, $dec->headers);
                }
                $body = strtoupper((string) $ctx['method']) === 'HEAD' ? '' : $dec->body;
                return new \Illuminate\Http\Response($body, $dec->status, $dec->headers + ['Content-Type' => $dec->contentType]);
            }
        } catch (\Throwable $e) {
            $ctx = null; // strict fail-open
        }
        $response = $next($request);
        if ($ctx !== null && is_object($response) && method_exists($response, 'getStatusCode')) {
            $this->shield->finish($ctx, (int) $response->getStatusCode());
        }
        return $response;
    }

    /** Laravel calls this after the response has been sent. */
    public function terminate($request, $response): void
    {
        $this->shield->background();
    }
}
