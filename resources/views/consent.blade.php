<!DOCTYPE html>
<html lang="{{ str_replace('_', '-', app()->getLocale()) }}">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="referrer" content="no-referrer">
    <title>{{ __('Authorize access') }} · {{ config('app.name') }}</title>
    <style>
        :root { color-scheme: light dark; --fg: #1f2328; --muted: #59636e; --line: #d1d9e0; --bg: #f6f8fa; --card: #fff; --warn-bg: #fff8c5; --warn-line: #d4a72c; --primary: #1f6feb; }
        @media (prefers-color-scheme: dark) { :root { --fg: #e6edf3; --muted: #9198a1; --line: #3d444d; --bg: #0d1117; --card: #151b23; --warn-bg: #3b2e00; --warn-line: #9e6a03; --primary: #388bfd; } }
        * { box-sizing: border-box; }
        body { margin: 0; min-height: 100vh; display: grid; place-items: center; padding: 1.5rem; background: var(--bg); color: var(--fg); font: 15px/1.5 system-ui, -apple-system, "Segoe UI", sans-serif; }
        main { width: 100%; max-width: 28rem; background: var(--card); border: 1px solid var(--line); border-radius: 12px; padding: 1.75rem; }
        h1 { margin: 0 0 1rem; font-size: 1.25rem; }
        .target { margin: 0 0 .25rem; font-size: 1.5rem; font-weight: 700; word-break: break-all; }
        .uri { margin: 0 0 1.25rem; color: var(--muted); font: 13px/1.4 ui-monospace, SFMono-Regular, Menlo, monospace; word-break: break-all; }
        dl { margin: 0 0 1.25rem; display: grid; grid-template-columns: auto 1fr; gap: .25rem 1rem; }
        dt { color: var(--muted); }
        dd { margin: 0; word-break: break-word; }
        .warning { margin: 0 0 1.5rem; padding: .75rem 1rem; background: var(--warn-bg); border: 1px solid var(--warn-line); border-radius: 8px; }
        .actions { display: flex; gap: .75rem; justify-content: flex-end; }
        button { font: inherit; font-weight: 600; padding: .55rem 1.1rem; border-radius: 8px; cursor: pointer; border: 1px solid var(--line); background: var(--card); color: var(--fg); }
        button[value="allow"] { background: var(--primary); border-color: var(--primary); color: #fff; }
    </style>
</head>
<body>
<main>
    <h1>{{ __('An application wants to access your account') }}</h1>

    <p class="target">{{ $target }}</p>
    <p class="uri">{{ $params['redirect_uri'] }}</p>

    <dl>
        @if ($clientName)
            <dt>{{ __('Application') }}</dt>
            <dd>{{ $clientName }} <small>({{ __('stated by the application itself') }})</small></dd>
        @endif
        <dt>{{ __('Account') }}</dt>
        <dd>{{ $userLabel }}</dd>
        <dt>{{ __('Instance') }}</dt>
        <dd>{{ config('app.name') }}</dd>
    </dl>

    <p class="warning">
        {{ __('If you allow this, the application gets a token with all of your rights on this instance. Only allow it if you started this login yourself and trust the address above.') }}
    </p>

    <form method="POST" action="{{ route('nuxbe-oauth.approve') }}">
        @csrf
        @foreach (['client_id', 'redirect_uri', 'response_type', 'code_challenge', 'code_challenge_method', 'state'] as $field)
            @if (filled($params[$field] ?? null))
                <input type="hidden" name="{{ $field }}" value="{{ $params[$field] }}">
            @endif
        @endforeach
        <div class="actions">
            <button type="submit" name="decision" value="deny">{{ __('Deny') }}</button>
            <button type="submit" name="decision" value="allow">{{ __('Allow') }}</button>
        </div>
    </form>
</main>
</body>
</html>
