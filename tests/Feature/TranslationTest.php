<?php

test('consent and error pages are translated to german', function (): void {
    app()->setLocale('de');
    $redirectUri = 'https://app.example.com/callback';

    $this->actingAs($this->user)
        ->get('/oauth/authorize?'.http_build_query(authorizeParams($redirectUri)))
        ->assertOk()
        ->assertSee('Zugriff erlauben')
        ->assertSee('Erlauben')
        ->assertDontSee('Authorize access');

    $this->actingAs($this->user)
        ->get('/oauth/authorize?'.http_build_query(authorizeParams($redirectUri, ['redirect_uri' => 'https://evil.example.com/cb'])))
        ->assertStatus(400)
        ->assertSee('Ungültige client_id oder redirect_uri.');
});

test('every translated string has a german translation', function (): void {
    $keys = collect([
        ...glob(__DIR__.'/../../src/*.php'),
        ...glob(__DIR__.'/../../src/*/*.php'),
        ...glob(__DIR__.'/../../resources/views/*.php'),
    ])
        ->flatMap(fn (string $file): array => preg_match_all("/__\\('((?:[^'\\\\]|\\\\.)*)'/", file_get_contents($file), $m) ? $m[1] : [])
        ->map(fn (string $key): string => stripslashes($key))
        ->unique();

    $german = json_decode(file_get_contents(__DIR__.'/../../lang/de.json'), true);

    expect($keys)->not->toBeEmpty()
        ->and($keys->diff(array_keys($german))->values()->all())->toBe([]);
});
