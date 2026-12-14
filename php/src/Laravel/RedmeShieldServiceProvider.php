<?php

namespace RedmeShield\Laravel;

use Illuminate\Support\ServiceProvider;
use RedmeShield\Shield;

// A definition for Laravel only: requested directly (or loaded without Laravel) this file does nothing.
if (!class_exists(ServiceProvider::class)) {
    return;
}

/**
 * Laravel integration. Discovered automatically (composer.json "extra.laravel"): `composer require
 * ai3inc/redme-shield` is all it takes. Settings are the REDME_SHIELD_* entries of .env; they are read through
 * config/redme-shield.php so that `php artisan config:cache` keeps working.
 */
final class RedmeShieldServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $this->mergeConfigFrom(__DIR__ . '/config.php', 'redme-shield');
        $this->app->singleton(Shield::class, function ($app) {
            Shield::configure(array_filter((array) $app['config']->get('redme-shield', []), static function ($v) {
                return is_scalar($v) && (string) $v !== '';
            }));
            $opts = [
                'preset' => 'laravel',
                'documentRoot' => $app->publicPath(),
                // A decoy rule never applies to a path the application has a route for.
                // A route for any method counts (a POST-only route is real too); a fallback or catch-all route does not.
                'realPath' => static function (string $path) use ($app): bool {
                    $routes = $app['router']->getRoutes();
                    foreach (['GET', 'POST', 'PUT', 'PATCH', 'DELETE'] as $method) {
                        try {
                            $route = $routes->match(\Illuminate\Http\Request::create($path, $method));
                        } catch (\Throwable $e) {
                            continue; // no route for this method (the route of another method is found in its own turn)
                        }
                        $uri = ltrim((string) $route->uri(), '/');
                        if (empty($route->isFallback) && $uri !== '' && $uri[0] !== '{') {
                            return true;
                        }
                    }
                    return false;
                },
            ];
            if (Shield::env('REDME_SHIELD_STATE_DIR') === null) {
                $opts['stateDir'] = $app->storagePath() . '/framework/redme-shield';
            }
            return Shield::fromEnv($opts);
        });
    }

    public function boot(): void
    {
        if ($this->app->runningInConsole()) {
            $this->publishes([__DIR__ . '/config.php' => $this->app->configPath('redme-shield.php')], 'redme-shield-config');
            return;
        }
        $kernel = $this->app->make(\Illuminate\Contracts\Http\Kernel::class);
        if (method_exists($kernel, 'prependMiddleware')) {
            $kernel->prependMiddleware(Middleware::class);
        }
    }
}
