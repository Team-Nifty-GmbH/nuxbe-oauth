<?php

namespace TeamNiftyGmbH\NuxbeOAuth;

class PkceValidator
{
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
