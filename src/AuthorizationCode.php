<?php

namespace TeamNiftyGmbH\NuxbeOAuth;

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Str;

class AuthorizationCode
{
    private const CACHE_PREFIX = 'oauth_code:';

    private const TTL_MINUTES = 5;

    /**
     * Create a single use authorization code, bound to client, redirect URI and PKCE challenge.
     */
    public static function create(Authenticatable $user, array $params): string
    {
        $code = Str::random(64);

        Cache::put(self::CACHE_PREFIX.$code, [
            'user_type' => $user::class,
            'user_id' => $user->getAuthIdentifier(),
            'client_id' => $params['client_id'],
            'client_name' => $params['client_name'] ?? null,
            'redirect_uri' => $params['redirect_uri'],
            'code_challenge' => $params['code_challenge'],
        ], now()->addMinutes(self::TTL_MINUTES));

        return $code;
    }

    /**
     * Consume an authorization code (get and delete).
     * Returns the code data with the user model if valid, null otherwise.
     */
    public static function consume(string $code): ?array
    {
        // Cache::add is atomic, so of two concurrent requests with the same code only one gets past here.
        if (! Cache::add(self::CACHE_PREFIX.'used:'.$code, true, now()->addMinutes(self::TTL_MINUTES))) {
            return null;
        }

        $data = Cache::pull(self::CACHE_PREFIX.$code);

        if (! $data) {
            return null;
        }

        $data['user'] = $data['user_type']::find($data['user_id']);

        return $data['user'] ? $data : null;
    }
}
