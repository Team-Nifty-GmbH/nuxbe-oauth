<?php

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
    'wrong verifier' => [['code_verifier' => 'wrong-verifier'], 'The code_verifier is invalid.'],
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
