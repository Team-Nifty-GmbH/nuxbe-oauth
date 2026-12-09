<?php

use Illuminate\Auth\Events\Login;
use TeamNiftyGmbH\NuxbeOAuth\ClientValidator;
use TeamNiftyGmbH\NuxbeOAuth\PkceValidator;

const VERIFIER = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';

function authorizeParams(string $redirectUri, array $overrides = []): array
{
    return array_merge([
        'client_id' => ClientValidator::clientIdFromUri($redirectUri),
        'redirect_uri' => $redirectUri,
        'response_type' => 'code',
        'code_challenge' => PkceValidator::generateChallenge(VERIFIER),
        'code_challenge_method' => 'S256',
        'state' => 'xyz',
    ], $overrides);
}

function queryOf(string $url): array
{
    parse_str((string) parse_url($url, PHP_URL_QUERY), $query);

    return $query;
}

test('loopback redirect is approved without consent and the code buys a token', function (string $redirectUri): void {
    $this->postJson('/oauth/register', ['redirect_uris' => [$redirectUri], 'client_name' => 'nuxbe CLI'])->assertCreated();

    $response = $this->actingAs($this->user)->get('/oauth/authorize?'.http_build_query(authorizeParams($redirectUri)));

    $response->assertRedirect();
    $location = $response->headers->get('Location');
    expect($location)->toStartWith($redirectUri.'?');
    $query = queryOf($location);
    expect($query['state'])->toBe('xyz')->and($query['code'])->toHaveLength(64);

    $token = $this->postJson('/oauth/token', [
        'grant_type' => 'authorization_code',
        'code' => $query['code'],
        'redirect_uri' => $redirectUri,
        'client_id' => ClientValidator::clientIdFromUri($redirectUri),
        'code_verifier' => VERIFIER,
    ]);

    $token->assertOk()->assertJsonPath('token_type', 'Bearer');
    expect(array_keys($token->json()))->toBe(['access_token', 'token_type'])
        ->and($this->user->tokens()->sole()->name)->toBe('oauth: nuxbe CLI');
})->with([
    'ipv4' => 'http://127.0.0.1:53682/callback',
    'ipv6' => 'http://[::1]:53682/callback',
    'localhost' => 'http://localhost:53682/callback',
]);

test('non loopback redirect shows consent and issues no code on GET', function (string $redirectUri, string $target): void {
    $response = $this->actingAs($this->user)->get('/oauth/authorize?'.http_build_query(authorizeParams($redirectUri)));

    $response->assertOk()
        ->assertSee($target)
        ->assertSee($redirectUri)
        ->assertSee('Jane Doe')
        ->assertSee('all of your rights')
        ->assertHeader('X-Frame-Options', 'DENY');
    expect($response->headers->get('Location'))->toBeNull();
})->with([
    'https' => ['https://app.example.com/callback', 'https://app.example.com'],
    'custom scheme' => ['claude://oauth/callback', 'claude://oauth'],
    'remote http' => ['http://127.0.0.1.example.com/callback', 'http://127.0.0.1.example.com'],
    'userinfo trick' => ['http://127.0.0.1@example.com/callback', 'http://example.com'],
]);

test('consent shows the registered client name', function (): void {
    $redirectUri = 'https://app.example.com/callback';
    $this->postJson('/oauth/register', ['redirect_uris' => [$redirectUri], 'client_name' => 'Example Desktop']);

    $this->actingAs($this->user)
        ->get('/oauth/authorize?'.http_build_query(authorizeParams($redirectUri)))
        ->assertSee('Example Desktop');
});

test('allow on the consent screen issues a code', function (): void {
    $redirectUri = 'https://app.example.com/callback';

    $response = $this->actingAs($this->user)->post('/oauth/authorize', authorizeParams($redirectUri, ['decision' => 'allow']));

    $location = $response->assertRedirect()->headers->get('Location');
    expect($location)->toStartWith($redirectUri.'?')
        ->and(queryOf($location))->toHaveKeys(['code', 'state']);
});

test('deny redirects with access_denied and state', function (): void {
    $redirectUri = 'https://app.example.com/callback?tenant=1';

    $response = $this->actingAs($this->user)->post('/oauth/authorize', authorizeParams($redirectUri, ['decision' => 'deny']));

    $response->assertRedirect($redirectUri.'&error=access_denied&state=xyz');
});

test('approve needs a logged in user', function (): void {
    $this->post('/oauth/authorize', authorizeParams('https://app.example.com/callback', ['decision' => 'allow']))
        ->assertUnauthorized();
});

test('approve needs a csrf token', function (): void {
    $this->app->detectEnvironment(fn () => 'production');

    $this->actingAs($this->user)
        ->post('/oauth/authorize', authorizeParams('https://app.example.com/callback', ['decision' => 'allow']))
        ->assertStatus(419);
});

test('approve validates the client again', function (): void {
    $params = authorizeParams('https://app.example.com/callback', ['decision' => 'allow', 'redirect_uri' => 'https://evil.example.com/callback']);

    $this->actingAs($this->user)->post('/oauth/authorize', $params)
        ->assertStatus(400)
        ->assertJsonPath('error', 'invalid_request');
});

test('mismatched client id or disallowed scheme is refused without redirecting', function (array $params): void {
    $response = $this->actingAs($this->user)->get('/oauth/authorize?'.http_build_query($params));

    $response->assertStatus(400)->assertJsonPath('error', 'invalid_request');
    expect($response->headers->get('Location'))->toBeNull();
})->with([
    'client id of another uri' => [authorizeParams('http://127.0.0.1:1/callback', ['redirect_uri' => 'https://evil.example.com/callback'])],
    'disallowed scheme' => [authorizeParams('javascript://alert(1)')],
]);

test('guest is sent to login and resumes after login', function (): void {
    $params = authorizeParams('http://127.0.0.1:53682/callback');

    $this->get('/oauth/authorize?'.http_build_query($params))->assertRedirect(route('login'));
    expect(session('oauth_pending'))->toBe($params);

    event(new Login('web', $this->user, false));

    expect(session('url.intended'))->toBe('/oauth/authorize?'.http_build_query($params))
        ->and(session()->has('oauth_pending'))->toBeFalse();
});
