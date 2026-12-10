<?php

use Laravel\Mcp\Facades\Mcp;
use TeamNiftyGmbH\NuxbeOAuth\Tests\Fixtures\SeoServer;

test('authorization server metadata lists the endpoints', function (string $path, string $issuer): void {
    $this->getJson($path)
        ->assertOk()
        ->assertExactJson([
            'issuer' => url($issuer),
            'authorization_endpoint' => 'http://localhost/oauth/authorize',
            'token_endpoint' => 'http://localhost/oauth/token',
            'registration_endpoint' => 'http://localhost/oauth/register',
            'response_types_supported' => ['code'],
            'grant_types_supported' => ['authorization_code'],
            'code_challenge_methods_supported' => ['S256'],
            'scopes_supported' => ['mcp:use'],
            'token_endpoint_auth_methods_supported' => ['none'],
        ]);
})->with([
    'root' => ['/.well-known/oauth-authorization-server', '/'],
    'nested' => ['/.well-known/oauth-authorization-server/nuxbe-mcp/tickets', '/nuxbe-mcp/tickets'],
    'openid root' => ['/.well-known/openid-configuration', '/'],
    'openid inserted' => ['/.well-known/openid-configuration/nuxbe-mcp/tickets', '/nuxbe-mcp/tickets'],
    'openid appended' => ['/nuxbe-mcp/tickets/.well-known/openid-configuration', '/nuxbe-mcp/tickets'],
]);

test('protected resource metadata names the authorization server', function (string $path, string $resource): void {
    $this->getJson($path)
        ->assertOk()
        ->assertExactJson([
            'resource' => url($resource),
            'authorization_servers' => [url($resource)],
            'scopes_supported' => ['mcp:use'],
            'bearer_methods_supported' => ['header'],
        ]);
})->with([
    'root' => ['/.well-known/oauth-protected-resource', '/'],
    'nested' => ['/.well-known/oauth-protected-resource/nuxbe-mcp', '/nuxbe-mcp'],
]);

test('metadata is not served for paths outside the mcp servers', function (string $path): void {
    $this->getJson($path)->assertNotFound();
})->with([
    '/oidc/.well-known/openid-configuration',
    '/.well-known/openid-configuration/oidc',
    '/.well-known/oauth-authorization-server/oidc',
    '/.well-known/oauth-protected-resource/oidc',
]);

test('protected resource metadata names the mcp server behind the path', function (): void {
    Mcp::web('/nuxbe-mcp/seo', SeoServer::class);

    $this->getJson('/.well-known/oauth-protected-resource/nuxbe-mcp/seo')
        ->assertOk()
        ->assertJsonPath('resource', url('/nuxbe-mcp/seo'))
        ->assertJsonPath('resource_name', 'Nuxbe SEO');

    $this->getJson('/.well-known/oauth-protected-resource/nuxbe-mcp/unknown')
        ->assertOk()
        ->assertJsonMissingPath('resource_name');
});

test('protected resource metadata names the mcp server with cached routes', function (): void {
    Mcp::web('/nuxbe-mcp/seo', SeoServer::class);

    // route:cache stores the route closure of Mcp::web() as a serialized string.
    foreach (app('router')->getRoutes() as $route) {
        $route->prepareForSerialization();
    }

    $this->getJson('/.well-known/oauth-protected-resource/nuxbe-mcp/seo')
        ->assertOk()
        ->assertJsonPath('resource_name', 'Nuxbe SEO');
});
