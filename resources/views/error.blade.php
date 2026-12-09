<!DOCTYPE html>
<html lang="{{ str_replace('_', '-', app()->getLocale()) }}">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="referrer" content="no-referrer">
    <title>{{ __('Authorization failed') }} · {{ config('app.name') }}</title>
    <style>
        :root { color-scheme: light dark; }
        body { margin: 0; min-height: 100vh; display: grid; place-items: center; padding: 1.5rem; font: 15px/1.5 system-ui, -apple-system, "Segoe UI", sans-serif; }
        main { max-width: 28rem; }
        h1 { font-size: 1.25rem; margin: 0 0 .75rem; }
        code { font: 13px ui-monospace, SFMono-Regular, Menlo, monospace; opacity: .7; }
    </style>
</head>
<body>
<main>
    <h1>{{ __('This authorization request is invalid') }}</h1>
    <p>{{ $description }}</p>
    <p><code>{{ $error }}</code></p>
</main>
</body>
</html>
