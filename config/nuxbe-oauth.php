<?php

return [
    /*
     * URL schemes a client may register besides http and https, for desktop apps that
     * receive the callback through their own scheme. Such clients always see the
     * consent screen; only loopback redirects (http://127.0.0.1, [::1], localhost)
     * are approved without asking.
     */
    'custom_schemes' => ['claude', 'cursor', 'vscode', 'obsidian'],

    /*
     * Session guard of the browser login. Pinned so that a host whose default guard also
     * accepts bearer tokens (Sanctum) cannot trade an existing token for a new one.
     */
    'guard' => 'web',
];
