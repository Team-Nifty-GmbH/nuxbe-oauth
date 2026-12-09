<?php

namespace TeamNiftyGmbH\NuxbeOAuth;

use Illuminate\Support\Facades\Cache;

class ClientValidator
{
    private const NAME_CACHE_PREFIX = 'oauth_client_name:';

    private const NAME_TTL_DAYS = 30;

    /**
     * Generate a deterministic client ID from a redirect URI.
     */
    public static function clientIdFromUri(string $redirectUri): string
    {
        return 'flux_'.substr(hash('sha256', $redirectUri), 0, 16);
    }

    /**
     * Validate that a client ID matches the redirect URI and the scheme is allowed.
     */
    public static function validate(string $clientId, string $redirectUri): bool
    {
        return static::isSchemeAllowed($redirectUri)
            && hash_equals(static::clientIdFromUri($redirectUri), $clientId);
    }

    public static function isSchemeAllowed(string $redirectUri): bool
    {
        return in_array(parse_url($redirectUri, PHP_URL_SCHEME), static::getAllowedSchemes(), true);
    }

    public static function getAllowedSchemes(): array
    {
        return array_values(array_unique(['https', 'http', ...config('nuxbe-oauth.custom_schemes', [])]));
    }

    /**
     * A redirect to the user's own machine (RFC 8252 loopback): only the app that listens on
     * that port receives the code, so it is safe to approve without asking.
     */
    public static function isLoopback(string $redirectUri): bool
    {
        return parse_url($redirectUri, PHP_URL_SCHEME) === 'http'
            && in_array(parse_url($redirectUri, PHP_URL_HOST), ['127.0.0.1', '[::1]', 'localhost'], true);
    }

    /**
     * Client IDs are derived from the redirect URI, so the name given at registration is only
     * remembered for display. It is self-declared by the client and never proves its identity.
     */
    public static function rememberName(string $clientId, ?string $name): void
    {
        if (filled($name)) {
            Cache::put(self::NAME_CACHE_PREFIX.$clientId, $name, now()->addDays(self::NAME_TTL_DAYS));
        }
    }

    public static function name(string $clientId): ?string
    {
        return Cache::get(self::NAME_CACHE_PREFIX.$clientId);
    }
}
