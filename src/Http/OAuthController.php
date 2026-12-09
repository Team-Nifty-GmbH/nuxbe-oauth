<?php

namespace TeamNiftyGmbH\NuxbeOAuth\Http;

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Http\Exceptions\HttpResponseException;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Http\Response;
use Illuminate\Routing\Controller;
use Illuminate\Support\Str;
use TeamNiftyGmbH\NuxbeOAuth\AuthorizationCode;
use TeamNiftyGmbH\NuxbeOAuth\ClientValidator;
use TeamNiftyGmbH\NuxbeOAuth\PkceValidator;

class OAuthController extends Controller
{
    /**
     * OAuth Protected Resource Metadata (RFC 9728).
     */
    public function protectedResourceMetadata(?string $path = ''): JsonResponse
    {
        return response()->json([
            'resource' => url('/'.$path),
            'authorization_servers' => [url('/'.$path)],
            'scopes_supported' => ['mcp:use'],
            'bearer_methods_supported' => ['header'],
        ]);
    }

    /**
     * OAuth Authorization Server Metadata (RFC 8414).
     */
    public function authorizationServerMetadata(?string $path = ''): JsonResponse
    {
        $baseUrl = rtrim(config('app.url'), '/');

        return response()->json([
            'issuer' => url('/'.$path),
            'authorization_endpoint' => $baseUrl.'/oauth/authorize',
            'token_endpoint' => $baseUrl.'/oauth/token',
            'registration_endpoint' => $baseUrl.'/oauth/register',
            'response_types_supported' => ['code'],
            'grant_types_supported' => ['authorization_code'],
            'code_challenge_methods_supported' => ['S256'],
            'scopes_supported' => ['mcp:use'],
            'token_endpoint_auth_methods_supported' => ['none'],
        ]);
    }

    /**
     * Dynamic client registration (RFC 7591). The client_id is derived from the redirect_uri.
     */
    public function register(Request $request): JsonResponse
    {
        $validated = $request->validate([
            'redirect_uris' => 'required|array|min:1',
            'redirect_uris.*' => 'required|string',
            'client_name' => 'nullable|string|max:255',
        ]);

        $redirectUri = $validated['redirect_uris'][0];

        if (! ClientValidator::isSchemeAllowed($redirectUri)) {
            return response()->json([
                'error' => 'invalid_redirect_uri',
                'error_description' => __('The redirect URI scheme is not allowed.'),
                'allowed_schemes' => ClientValidator::getAllowedSchemes(),
            ], 400);
        }

        $clientId = ClientValidator::clientIdFromUri($redirectUri);
        ClientValidator::rememberName($clientId, $validated['client_name'] ?? null);

        return response()->json([
            'client_id' => $clientId,
            'redirect_uris' => $validated['redirect_uris'],
            'client_name' => $validated['client_name'] ?? null,
            'grant_types' => ['authorization_code'],
            'token_endpoint_auth_method' => 'none',
        ], 201);
    }

    /**
     * Authorization endpoint. Loopback redirects are approved right away, every other
     * redirect gets a consent screen that posts to approve().
     */
    public function authorize(Request $request): RedirectResponse|Response
    {
        $params = $this->authorizationParams($request);

        if (! $request->user()) {
            session(['oauth_pending' => $request->query()]);

            return redirect()->route('login');
        }

        if (ClientValidator::isLoopback($params['redirect_uri'])) {
            return $this->issueCode($request->user(), $params);
        }

        $user = $request->user();
        $scheme = parse_url($params['redirect_uri'], PHP_URL_SCHEME);
        $host = parse_url($params['redirect_uri'], PHP_URL_HOST);
        $port = parse_url($params['redirect_uri'], PHP_URL_PORT);

        return response()
            ->view('nuxbe-oauth::consent', [
                'params' => $params,
                'clientName' => $params['client_name'],
                'target' => $scheme.'://'.$host.($port ? ':'.$port : ''),
                'userLabel' => collect([$user->name ?? null, $user->email ?? null])->filter()->implode(' · ')
                    ?: (string) $user->getAuthIdentifier(),
            ])
            ->header('X-Frame-Options', 'DENY')
            ->header('Content-Security-Policy', "frame-ancestors 'none'");
    }

    /**
     * Answer of the consent screen. Everything is validated again; a code is only issued
     * for an explicit "allow" by the logged in user (CSRF protected by the web middleware).
     */
    public function approve(Request $request): RedirectResponse
    {
        abort_unless((bool) $request->user(), 401);

        $params = $this->authorizationParams($request);

        if ($request->input('decision') !== 'allow') {
            return redirect($this->redirectUrl($params['redirect_uri'], [
                'error' => 'access_denied',
                'state' => $params['state'] ?? null,
            ]));
        }

        return $this->issueCode($request->user(), $params);
    }

    /**
     * Token endpoint. Exchanges an authorization code for a Sanctum token.
     */
    public function token(Request $request): JsonResponse
    {
        $validated = $request->validate([
            'grant_type' => 'required|in:authorization_code',
            'code' => 'required|string',
            'redirect_uri' => 'required|string',
            'client_id' => 'required|string',
            'code_verifier' => 'required|string',
        ]);

        $codeData = AuthorizationCode::consume($validated['code']);

        if (! $codeData) {
            return $this->invalidGrant(__('The authorization code is invalid or has expired.'));
        }

        if ($codeData['client_id'] !== $validated['client_id']) {
            return $this->invalidGrant(__('The client_id does not match.'));
        }

        if ($codeData['redirect_uri'] !== $validated['redirect_uri']) {
            return $this->invalidGrant(__('The redirect_uri does not match.'));
        }

        if (! PkceValidator::verify($validated['code_verifier'], $codeData['code_challenge'])) {
            return $this->invalidGrant(__('The code_verifier is invalid.'));
        }

        $name = filled($codeData['client_name'] ?? null)
            ? 'oauth: '.Str::limit($codeData['client_name'], 100, '')
            : 'mcp-oauth';

        $token = $codeData['user']->createToken($name, ['*']);

        return response()->json([
            'access_token' => $token->plainTextToken,
            'token_type' => 'Bearer',
        ]);
    }

    protected function authorizationParams(Request $request): array
    {
        $validated = $request->validate([
            'client_id' => 'required|string',
            'redirect_uri' => 'required|string',
            'response_type' => 'required|in:code',
            'code_challenge' => 'required|string',
            'code_challenge_method' => 'required|in:S256',
            'state' => 'nullable|string',
        ]);

        // Never redirect to a URI that failed validation (RFC 6749 4.1.2.1): that would be an open redirect.
        if (! ClientValidator::validate($validated['client_id'], $validated['redirect_uri'])) {
            throw new HttpResponseException(response()->json([
                'error' => 'invalid_request',
                'error_description' => __('Invalid client_id or redirect_uri.'),
            ], 400));
        }

        $validated['client_name'] = ClientValidator::name($validated['client_id']);

        return $validated;
    }

    protected function issueCode(Authenticatable $user, array $params): RedirectResponse
    {
        return redirect($this->redirectUrl($params['redirect_uri'], [
            'code' => AuthorizationCode::create($user, $params),
            'state' => $params['state'] ?? null,
        ]));
    }

    protected function redirectUrl(string $redirectUri, array $query): string
    {
        return $redirectUri.(str_contains($redirectUri, '?') ? '&' : '?')
            .http_build_query(array_filter($query, 'filled'));
    }

    protected function invalidGrant(string $description): JsonResponse
    {
        return response()->json(['error' => 'invalid_grant', 'error_description' => $description], 400);
    }
}
