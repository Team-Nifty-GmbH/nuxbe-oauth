<?php

namespace TeamNiftyGmbH\NuxbeOAuth;

class PkceValidator
{
    /** RFC 7636 4.1: 43 to 128 unreserved characters. */
    public const VERIFIER_PATTERN = '/^[A-Za-z0-9\-._~]{43,128}\z/';

    /** BASE64URL of a SHA-256 hash without padding: always 43 characters. */
    public const CHALLENGE_PATTERN = '/^[A-Za-z0-9_-]{43}\z/';

    /**
     * Verify that a code verifier matches a code challenge (S256 method).
     */
    public static function verify(string $verifier, string $challenge): bool
    {
        return hash_equals($challenge, static::generateChallenge($verifier));
    }

    /**
     * Generate a code challenge from a verifier (S256 method).
     */
    public static function generateChallenge(string $verifier): string
    {
        return rtrim(strtr(base64_encode(hash('sha256', $verifier, true)), '+/', '-_'), '=');
    }
}
