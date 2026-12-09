<?php

namespace TeamNiftyGmbH\NuxbeOAuth;

use Illuminate\Auth\Events\Login;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\ServiceProvider;

class NuxbeOAuthServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $this->mergeConfigFrom(__DIR__.'/../config/nuxbe-oauth.php', 'nuxbe-oauth');
    }

    public function boot(): void
    {
        $this->loadRoutesFrom(__DIR__.'/../routes/oauth.php');
        $this->loadViewsFrom(__DIR__.'/../resources/views', 'nuxbe-oauth');

        $this->publishes([
            __DIR__.'/../config/nuxbe-oauth.php' => config_path('nuxbe-oauth.php'),
        ], 'nuxbe-oauth-config');

        // An authorization request that hit the login page continues once the user is logged in:
        // the login screen sends the user to url.intended.
        Event::listen(Login::class, function (): void {
            if (session()->has('oauth_pending')) {
                session()->put('url.intended', '/oauth/authorize?'.http_build_query(session()->pull('oauth_pending')));
            }
        });
    }
}
