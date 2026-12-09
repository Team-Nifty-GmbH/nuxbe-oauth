<?php

use TeamNiftyGmbH\NuxbeOAuth\ClientValidator;

test('registers a client with a deterministic client id', function (): void {
    $redirectUri = 'http://127.0.0.1:53682/callback';

    $this->postJson('/oauth/register', ['redirect_uris' => [$redirectUri], 'client_name' => 'nuxbe CLI'])
        ->assertCreated()
        ->assertExactJson([
            'client_id' => ClientValidator::clientIdFromUri($redirectUri),
            'redirect_uris' => [$redirectUri],
            'client_name' => 'nuxbe CLI',
            'grant_types' => ['authorization_code'],
            'token_endpoint_auth_method' => 'none',
        ]);

    expect(ClientValidator::name(ClientValidator::clientIdFromUri($redirectUri)))->toBe('nuxbe CLI');
});

test('rejects a disallowed redirect scheme', function (string $uri): void {
    $this->postJson('/oauth/register', ['redirect_uris' => [$uri]])
        ->assertStatus(400)
        ->assertJsonPath('error', 'invalid_redirect_uri')
        ->assertJsonPath('allowed_schemes', ['https', 'http', 'claude', 'cursor', 'vscode', 'obsidian']);
})->with(['ftp://example.com/callback', 'javascript:alert(1)']);

test('custom schemes come from the config', function (): void {
    config(['nuxbe-oauth.custom_schemes' => ['myapp']]);

    $this->postJson('/oauth/register', ['redirect_uris' => ['myapp://callback']])->assertCreated();
    $this->postJson('/oauth/register', ['redirect_uris' => ['claude://callback']])->assertStatus(400);
});
