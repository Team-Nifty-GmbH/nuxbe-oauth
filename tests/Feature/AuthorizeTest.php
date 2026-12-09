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

test('approve without a login keeps the request and goes to login', function (): void {
    $params = authorizeParams('https://app.example.com/callback');

    $this->post('/oauth/authorize', [...$params, 'decision' => 'allow'])->assertRedirect(route('login'));

    expect(session('oauth_pending'))->toBe($params);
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
        ->assertSee('Invalid client_id or redirect_uri.');
});

test('mismatched client id or disallowed scheme is refused without redirecting', function (array $params): void {
    $response = $this->actingAs($this->user)->get('/oauth/authorize?'.http_build_query($params));

    $response->assertStatus(400)->assertSee('invalid_request');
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

test('redirect uris that parsers read differently are refused', function (string $redirectUri): void {
    $response = $this->actingAs($this->user)->get('/oauth/authorize?'.http_build_query(authorizeParams($redirectUri)));

    $response->assertStatus(400)->assertSee('invalid_request');
    expect($response->headers->get('Location'))->toBeNull();
})->with([
    'backslash userinfo to loopback' => 'http://evil.com\@127.0.0.1/cb',
    'backslash userinfo to localhost' => 'http://evil.com\@localhost:8080/',
    'backslash userinfo on consent' => 'https://evil.com\@accounts.example.com/cb',
    'userinfo' => 'https://user:pass@example.com/cb',
    'userinfo to remote' => 'http://127.0.0.1@example.com/cb',
    'fragment' => 'http://127.0.0.1:8080/cb#x',
    'space' => 'http://127.0.0.1:8080/c b',
    'tab' => "http://127.0.0.1:8080/\tcb",
    'newline' => "https://example.com/cb\n",
    'odd host' => 'https://exa_mple.com/cb',
    'no host' => 'http:///cb',
    'remote http' => 'http://example.com/cb',
    'http on a loopback lookalike' => 'http://127.0.0.1.example.com/cb',
    'custom scheme without host' => 'claude:foo',
    'custom scheme with empty host' => 'claude:///cb',
    'too long' => 'https://example.com/'.str_repeat('a', 2048),
]);

test('backslash bypass does not yield a token', function (): void {
    $redirectUri = 'http://evil.com\@127.0.0.1/cb';

    $location = $this->actingAs($this->user)
        ->get('/oauth/authorize?'.http_build_query(authorizeParams($redirectUri)))
        ->headers->get('Location');

    expect($location)->toBeNull()
        ->and($this->user->tokens()->count())->toBe(0);
});

test('a bearer token on a host whose default guard accepts tokens gets no code', function (): void {
    config(['auth.defaults.guard' => 'sanctum']);
    $token = $this->user->createToken('existing', ['*'])->plainTextToken;

    $response = $this->withToken($token)
        ->get('/oauth/authorize?'.http_build_query(authorizeParams('http://127.0.0.1:53682/callback')));

    $response->assertRedirect(route('login'));
    expect($response->headers->get('Location'))->not->toContain('code=');

    $this->withToken($token)
        ->post('/oauth/authorize', authorizeParams('https://app.example.com/callback', ['decision' => 'allow']))
        ->assertRedirect(route('login'));
});

test('malformed parameters render an error page instead of redirecting', function (array $overrides): void {
    $response = $this->actingAs($this->user)
        ->from('https://elsewhere.example.com/')
        ->get('/oauth/authorize?'.http_build_query(authorizeParams('http://127.0.0.1:53682/callback', $overrides)));

    $response->assertStatus(400)->assertSee('invalid_request')->assertHeader('X-Frame-Options', 'DENY');
    expect($response->headers->get('Location'))->toBeNull();
})->with([
    'challenge too short' => [['code_challenge' => 'abc']],
    'challenge with padding' => [['code_challenge' => str_repeat('a', 42).'=']],
    'plain method' => [['code_challenge_method' => 'plain']],
    'token response type' => [['response_type' => 'token']],
    'state too long' => [['state' => str_repeat('s', 2049)]],
    'missing client' => [['client_id' => null]],
]);

test('a stale pending request is dropped at login', function (): void {
    $this->get('/oauth/authorize?'.http_build_query(authorizeParams('http://127.0.0.1:53682/callback')));

    $this->travel(11)->minutes();
    event(new Login('web', $this->user, false));

    expect(session()->has('url.intended'))->toBeFalse()
        ->and(session()->has('oauth_pending'))->toBeFalse();
});

test('a logged in authorize clears an older pending request', function (): void {
    session(['oauth_pending' => ['client_id' => 'x'], 'oauth_pending_at' => time()]);

    $this->actingAs($this->user)->get('/oauth/authorize?'.http_build_query(authorizeParams('http://127.0.0.1:53682/callback')));

    expect(session()->has('oauth_pending'))->toBeFalse();
});

test('state up to 2048 characters is passed through', function (): void {
    $state = str_repeat('s', 2048);

    $location = $this->actingAs($this->user)
        ->get('/oauth/authorize?'.http_build_query(authorizeParams('http://127.0.0.1:53682/callback', ['state' => $state])))
        ->headers->get('Location');

    expect(queryOf($location)['state'])->toBe($state);
});
