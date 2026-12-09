<?php

use Illuminate\Support\Facades\Cache;
use Laravel\Sanctum\PersonalAccessToken;
use TeamNiftyGmbH\NuxbeOAuth\AuthorizationCode;
use TeamNiftyGmbH\NuxbeOAuth\ClientValidator;
use TeamNiftyGmbH\NuxbeOAuth\PkceValidator;

beforeEach(function (): void {
    $this->redirectUri = 'claude://oauth/callback';
    $this->clientId = ClientValidator::clientIdFromUri($this->redirectUri);
    $this->verifier = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';
    $this->code = AuthorizationCode::create($this->user, [
        'client_id' => $this->clientId,
        'redirect_uri' => $this->redirectUri,
        'code_challenge' => PkceValidator::generateChallenge($this->verifier),
    ]);
    $this->exchange = fn (array $overrides = []) => $this->postJson('/oauth/token', array_merge([
        'grant_type' => 'authorization_code',
        'code' => $this->code,
        'redirect_uri' => $this->redirectUri,
        'client_id' => $this->clientId,
        'code_verifier' => $this->verifier,
    ], $overrides));
});

test('a code without client name yields an mcp-oauth token that authenticates', function (): void {
    $token = ($this->exchange)()->assertOk()->json('access_token');

    expect($this->user->tokens()->sole())
        ->name->toBe('mcp-oauth')
        ->abilities->toBe(['*'])
        ->and(PersonalAccessToken::findToken($token)->tokenable->is($this->user))->toBeTrue();
});

test('code can only be used once', function (): void {
    ($this->exchange)()->assertOk();
    ($this->exchange)()->assertStatus(400)->assertJsonPath('error', 'invalid_grant');
});

test('invalid exchanges are rejected and burn the code', function (array $overrides, string $description): void {
    ($this->exchange)($overrides)
        ->assertStatus(400)
        ->assertExactJson(['error' => 'invalid_grant', 'error_description' => $description]);

    ($this->exchange)()->assertStatus(400);
    expect($this->user->tokens()->count())->toBe(0);
})->with([
    'wrong verifier' => [['code_verifier' => str_repeat('a', 43)], 'The code_verifier is invalid.'],
    'other client' => [['client_id' => 'flux_0000000000000000'], 'The client_id does not match.'],
    'other redirect' => [['redirect_uri' => 'claude://other'], 'The redirect_uri does not match.'],
]);

test('unknown code is rejected', function (): void {
    ($this->exchange)(['code' => 'nope'])
        ->assertStatus(400)
        ->assertExactJson(['error' => 'invalid_grant', 'error_description' => 'The authorization code is invalid or has expired.']);
});

test('code expires after five minutes', function (): void {
    $this->travel(6)->minutes();

    ($this->exchange)()->assertStatus(400)->assertJsonPath('error', 'invalid_grant');
});

test('the token response must not be cached', function (): void {
    ($this->exchange)()->assertOk()->assertHeader('Cache-Control', 'no-store, private');
});

test('a code that is being consumed elsewhere is refused', function (): void {
    Cache::add('oauth_code:used:'.$this->code, true, 60);

    ($this->exchange)()->assertStatus(400)->assertJsonPath('error', 'invalid_grant');
});

test('verifier format is enforced', function (string $verifier): void {
    ($this->exchange)(['code_verifier' => $verifier])->assertUnprocessable();
})->with(['short' => str_repeat('a', 42), 'long' => str_repeat('a', 129), 'bad char' => str_repeat('a', 42).'+']);

// Input trimming middleware strips a trailing newline before validation, so the anchors are checked directly.
test('pkce patterns do not accept a trailing newline', function (): void {
    expect(preg_match(PkceValidator::VERIFIER_PATTERN, str_repeat('a', 43)))->toBe(1)
        ->and(preg_match(PkceValidator::VERIFIER_PATTERN, str_repeat('a', 43)."\n"))->toBe(0)
        ->and(preg_match(PkceValidator::CHALLENGE_PATTERN, str_repeat('a', 43)))->toBe(1)
        ->and(preg_match(PkceValidator::CHALLENGE_PATTERN, str_repeat('a', 43)."\n"))->toBe(0);
});

test('the token name is sanitized', function (): void {
    $code = AuthorizationCode::create($this->user, [
        'client_id' => $this->clientId,
        'redirect_uri' => $this->redirectUri,
        'code_challenge' => PkceValidator::generateChallenge($this->verifier),
        'client_name' => "Evil\u{202E}\n".str_repeat('y', 100),
    ]);

    ($this->exchange)(['code' => $code])->assertOk();

    expect($this->user->tokens()->sole()->name)->toBe('oauth: Evil'.str_repeat('y', 56));
});
