# nuxbe-oauth

A Laravel package for [Flux ERP](https://github.com/Team-Nifty-GmbH/flux-core) that turns an instance into a small OAuth 2.1 authorization server. Native apps such as the [nuxbe CLI](https://github.com/Team-Nifty-GmbH/nuxbe-cli) and MCP clients use it to log a user in through the browser and receive a Laravel Sanctum token.

Only the authorization code grant with PKCE (S256) is supported. Clients are public (no secret) and register themselves.

## Installation

```bash
composer require team-nifty-gmbh/nuxbe-oauth
```

The service provider is discovered automatically. The user model needs Sanctum's `HasApiTokens` trait, and the app needs a route named `login`.

The package registers `/oauth/authorize`, `/oauth/token` and `/oauth/register`, the same paths Laravel Passport uses, so it cannot run next to Passport. Older versions of the private nuxbe-ai package ship their own copy of these routes and of the login listener; drop that copy in the same release that requires this package.

## Endpoints

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/.well-known/oauth-authorization-server` | Authorization server metadata (RFC 8414) |
| `GET` | `/.well-known/oauth-protected-resource` | Protected resource metadata (RFC 9728) |
| `GET` | `/.well-known/openid-configuration` | Same document as the authorization server metadata |
| `POST` | `/oauth/register` | Dynamic client registration (RFC 7591) |
| `GET` | `/oauth/authorize` | Authorization endpoint |
| `POST` | `/oauth/authorize` | Answer of the consent screen |
| `POST` | `/oauth/token` | Exchanges a code for a token |

The metadata routes also answer below `nuxbe-mcp/...` paths, so an MCP server at `/nuxbe-mcp/tickets` is discovered at `/.well-known/oauth-authorization-server/nuxbe-mcp/tickets`, `/.well-known/openid-configuration/nuxbe-mcp/tickets` and `/nuxbe-mcp/tickets/.well-known/openid-configuration`. Other paths are left alone.

### Flow

```http
POST /oauth/register
{"redirect_uris": ["http://127.0.0.1:53682/callback"], "client_name": "nuxbe CLI"}

201 {"client_id": "flux_…", "redirect_uris": [...], "client_name": "nuxbe CLI",
     "grant_types": ["authorization_code"], "token_endpoint_auth_method": "none"}
```

The client ID is derived from the first redirect URI, so registering the same URI again returns the same ID.

The client then opens the browser at

```
/oauth/authorize?client_id=…&redirect_uri=…&response_type=code&code_challenge=…&code_challenge_method=S256&state=…
```

and finally exchanges the code it receives on its redirect URI:

```http
POST /oauth/token
{"grant_type": "authorization_code", "code": "…", "redirect_uri": "…", "client_id": "…", "code_verifier": "…"}

200 {"access_token": "1|…", "token_type": "Bearer"}
```

The token is a Sanctum personal access token of the user with the abilities `['*']`. It is named `oauth: <client_name>`, or `mcp-oauth` when the client registered no name.

Codes are valid for five minutes, can be used once (also under concurrent requests) and are bound to the client ID, the redirect URI and the PKCE challenge. A failed exchange uses the code up. The `code_challenge` must be 43 base64url characters, the `code_verifier` 43 to 128 characters of `A-Z a-z 0-9 - . _ ~` (RFC 7636). The token response carries `Cache-Control: no-store`.

### Redirect URIs

Only URIs that every parser reads the same way are accepted, at registration and on every authorization request: at most 2048 characters, no backslash, whitespace, control characters, userinfo or fragment, a host made of letters, digits, dots and hyphens (or `[::1]`) for `https`, and a non empty host for custom schemes. Plain `http` is only accepted for loopback (`127.0.0.1`, `[::1]`, `localhost`). Every entry of `redirect_uris` is checked.

## When the user is asked

A logged in user is only sent straight back to the client when the redirect URI points to their own machine: `http` with the host `127.0.0.1`, `[::1]` or `localhost`. Only the app listening on that port can receive the code.

Every other redirect URI (`https`, other `http` hosts, custom schemes) shows a consent screen first. It names the target host in large type, the full redirect URI, the client name the app registered (marked as self declared; control characters stripped, at most 60 characters, the first registration of a client ID wins), the account and the instance, and warns that the app gets a token with all of the user's rights. Allow posts the form back to `POST /oauth/authorize`, which validates the request again and checks the CSRF token before it issues a code. Deny sends the user back with `error=access_denied` and the `state`. A `GET` never issues a code for such a redirect, so a link alone cannot take a token.

An invalid request (malformed parameters, an unknown scheme, a client ID that does not belong to the redirect URI) is answered with a `400` error page and never redirected, neither to the redirect URI nor back to the referrer.

The browser login is read from the session guard in `nuxbe-oauth.guard` (default `web`), never from the app's default guard, so a bearer token cannot be traded for a new token.

A user who is not logged in is sent to the `login` route, also when the consent form is posted after the login ended. The request is kept in the session for ten minutes and becomes `url.intended` on the `Login` event, so a login screen that redirects to the intended URL (as Flux ERP does) continues the authorization afterwards.

The consent screen is a standalone Blade view, `nuxbe-oauth::consent`. Its texts go through `__()` and ship with a German translation (`lang/de.json`), and it can be replaced by publishing a view to `resources/views/vendor/nuxbe-oauth/consent.blade.php`.

## Configuration

```bash
php artisan vendor:publish --tag=nuxbe-oauth-config
```

| Key | Default | Meaning |
| --- | --- | --- |
| `custom_schemes` | `['claude', 'cursor', 'vscode', 'obsidian']` | URL schemes a client may register besides `http` and `https` |
| `guard` | `web` | Session guard that holds the browser login |

## Testing

```bash
composer test
composer lint
```

## License

MIT, see [LICENSE](LICENSE).
