<?php

namespace TeamNiftyGmbH\NuxbeOAuth;

use Illuminate\Support\Facades\Cache;

class ClientValidator
{
    private const NAME_CACHE_PREFIX = 'oauth_client_name:';

    private const NAME_TTL_DAYS = 30;

    private const NAME_MAX_LENGTH = 60;

    public const REDIRECT_URI_MAX_LENGTH = 2048;

    /**
     * Generate a deterministic client ID from a redirect URI.
     */
    public static function clientIdFromUri(string $redirectUri): string
    {
        return 'flux_'.substr(hash('sha256', $redirectUri), 0, 16);
    }

    /**
     * Validate that a client ID matches the redirect URI and the redirect URI is acceptable.
     */
    public static function validate(string $clientId, string $redirectUri): bool
    {
        return static::isValidRedirectUri($redirectUri)
            && hash_equals(static::clientIdFromUri($redirectUri), $clientId);
    }

    /**
     * Only URIs that every parser reads the same way: PHP's parse_url and browsers disagree on
     * backslashes, whitespace and userinfo, which would let the shown or checked host differ from
     * the host the browser actually goes to.
     */
    public static function isValidRedirectUri(string $redirectUri): bool
    {
        if (strlen($redirectUri) > self::REDIRECT_URI_MAX_LENGTH
            || preg_match('/[\\\\\s#\x00-\x1F\x7F]/', $redirectUri)
        ) {
            return false;
        }

        $parts = parse_url($redirectUri);

        if ($parts === false
            || ! in_array($parts['scheme'] ?? null, static::getAllowedSchemes(), true)
            || isset($parts['user']) || isset($parts['pass']) || isset($parts['fragment'])
        ) {
            return false;
        }

        $host = $parts['host'] ?? '';

        if (! in_array($parts['scheme'], ['http', 'https'], true)) {
            return $host !== '';
        }

        if ($host !== '[::1]' && preg_match('/^[a-z0-9.-]+\z/i', $host) !== 1) {
            return false;
        }

        // Plain http only to the user's own machine, everything remote must be https.
        return $parts['scheme'] === 'https' || static::isLoopback($redirectUri);
    }

    public static function getAllowedSchemes(): array
    {
        return array_values(array_unique(['https', 'http', ...config('nuxbe-oauth.custom_schemes', [])]));
    }

    /**
     * A redirect to the user's own machine (RFC 8252 loopback): only the app that listens on
     * that port receives the code, so it is safe to approve without asking.
     * Callers must have checked the URI with isValidRedirectUri() first.
     */
    public static function isLoopback(string $redirectUri): bool
    {
        return parse_url($redirectUri, PHP_URL_SCHEME) === 'http'
            && in_array(strtolower((string) parse_url($redirectUri, PHP_URL_HOST)), ['127.0.0.1', '[::1]', 'localhost'], true);
    }

    /**
     * Client IDs are derived from the redirect URI and registration is unauthenticated, so the
     * name is only remembered for display, first registration wins, and it never proves anything.
     */
    public static function rememberName(string $clientId, ?string $name): void
    {
        if ($name = static::sanitizeName($name)) {
            Cache::add(self::NAME_CACHE_PREFIX.$clientId, $name, now()->addDays(self::NAME_TTL_DAYS));
        }
    }

    public static function name(string $clientId): ?string
    {
        return Cache::get(self::NAME_CACHE_PREFIX.$clientId);
    }

    public static function sanitizeName(?string $name): ?string
    {
        $name = trim(preg_replace('/[\p{Cc}\p{Cf}]/u', '', (string) $name) ?? '');

        return $name === '' ? null : mb_substr($name, 0, self::NAME_MAX_LENGTH);
    }
}
