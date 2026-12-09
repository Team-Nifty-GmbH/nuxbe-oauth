<?php

namespace TeamNiftyGmbH\NuxbeOAuth;

/**
 * An authorization request parked in the session while the user logs in.
 */
class PendingRequest
{
    private const TTL_SECONDS = 600;

    private const KEYS = ['client_id', 'redirect_uri', 'response_type', 'code_challenge', 'code_challenge_method', 'state'];

    public static function put(array $params): void
    {
        session([
            'oauth_pending' => array_intersect_key($params, array_flip(self::KEYS)),
            'oauth_pending_at' => now()->getTimestamp(),
        ]);
    }

    public static function pull(): ?array
    {
        $params = session()->pull('oauth_pending');
        $at = session()->pull('oauth_pending_at');

        return is_array($params) && is_int($at) && now()->getTimestamp() - $at <= self::TTL_SECONDS ? $params : null;
    }

    public static function forget(): void
    {
        session()->forget(['oauth_pending', 'oauth_pending_at']);
    }
}
