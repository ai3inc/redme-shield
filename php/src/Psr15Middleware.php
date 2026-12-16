<?php

namespace RedmeShield;

use Psr\Http\Message\ResponseFactoryInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\MiddlewareInterface;
use Psr\Http\Server\RequestHandlerInterface;

// A definition for PSR-15 applications only: requested directly (or loaded without those interfaces) this file does nothing.
if (!interface_exists(MiddlewareInterface::class)) {
    return;
}

/**
 * PSR-15 middleware (Slim, Mezzio, Laminas, Symfony with a PSR bridge, …). Put it first in the pipeline:
 *
 *   $app->add(new \RedmeShield\Psr15Middleware($responseFactory));
 *
 * The PSR interfaces come from your framework; this package does not depend on them.
 */
final class Psr15Middleware implements MiddlewareInterface
{
    private $shield;
    private $responses;
    private static $hooked = false;

    public function __construct(ResponseFactoryInterface $responses, ?Shield $shield = null)
    {
        $this->responses = $responses;
        $this->shield = $shield ?? Shield::fromEnv();
    }

    public function shield(): Shield
    {
        return $this->shield;
    }

    public function process(ServerRequestInterface $request, RequestHandlerInterface $handler): ResponseInterface
    {
        $ctx = null;
        try {
            $headers = [];
            foreach ($request->getHeaders() as $name => $values) {
                $headers[strtolower((string) $name)] = implode(', ', (array) $values);
            }
            $server = $request->getServerParams();
            $path = Shield::decodePath($request->getUri()->getPath() !== '' ? $request->getUri()->getPath() : '/');
            $ctx = [
                'who' => $this->shield->resolveClient($server['REMOTE_ADDR'] ?? '', $headers),
                'path' => $path,
                'method' => $request->getMethod(),
                'host' => (string) ($headers['host'] ?? ''),
                'query' => $request->getUri()->getQuery(),
                'ua' => (string) ($headers['user-agent'] ?? ''),
                'headers' => $headers,
            ];
            $dec = $this->shield->decideRequest(['method' => $ctx['method'], 'path' => $path, 'query' => $ctx['query'], 'host' => $ctx['host'], 'clientIp' => $ctx['who']['ip'], 'clientScope' => $ctx['who']['scope'], 'headers' => $headers, 'req' => $request]);
            if ($dec !== null) {
                $this->afterResponse();
                $fresh = $dec->notModified((string) ($headers['if-none-match'] ?? ''), (string) ($headers['if-modified-since'] ?? ''), (string) $ctx['method']);
                $res = $this->responses->createResponse($fresh ? 304 : $dec->status);
                foreach ($dec->headers as $k => $v) {
                    $res = $res->withHeader($k, $v);
                }
                if (!$fresh) {
                    $res = $res->withHeader('Content-Type', $dec->contentType);
                    if (strtoupper($ctx['method']) !== 'HEAD') {
                        $res->getBody()->write($dec->body);
                    } else {
                        // A HEAD answer names the length of the body it leaves out, as a file server's does.
                        $res = $res->withHeader('Content-Length', (string) strlen($dec->body));
                    }
                }
                return $res;
            }
        } catch (\Throwable $e) {
            // strict fail-open: the application answers as if the engine were not there
        }
        $response = $handler->handle($request);
        if ($ctx !== null) {
            $this->shield->finish($ctx, $response->getStatusCode());
            $this->afterResponse();
        }
        return $response;
    }

    // Periodic work waits until PHP has written the response (a shutdown function that runs last). Long-running
    // servers never reach it: there, run `redme-shield tick` on a schedule or call $shield->tick() from a timer.
    private function afterResponse(): void
    {
        if (self::$hooked || PHP_SAPI === 'cli') {
            return;
        }
        self::$hooked = true;
        $shield = $this->shield;
        register_shutdown_function(static function () use ($shield) {
            register_shutdown_function(static function () use ($shield) {
                $shield->background();
            });
        });
    }
}
