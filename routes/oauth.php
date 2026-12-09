<?php

use Illuminate\Support\Facades\Route;
use TeamNiftyGmbH\NuxbeOAuth\Http\OAuthController;

Route::get('/.well-known/oauth-protected-resource', [OAuthController::class, 'protectedResourceMetadata'])
    ->name('mcp.oauth.protected-resource');
Route::get('/.well-known/oauth-protected-resource/{path}', [OAuthController::class, 'protectedResourceMetadata'])
    ->where('path', 'nuxbe-mcp(/.*)?')
    ->name('mcp.oauth.protected-resource.nested');
Route::get('/.well-known/oauth-authorization-server', [OAuthController::class, 'authorizationServerMetadata'])
    ->name('mcp.oauth.authorization-server');
Route::get('/.well-known/oauth-authorization-server/{path}', [OAuthController::class, 'authorizationServerMetadata'])
    ->where('path', 'nuxbe-mcp(/.*)?')
    ->name('mcp.oauth.authorization-server.nested');
Route::get('/.well-known/openid-configuration/{path?}', [OAuthController::class, 'authorizationServerMetadata'])
    ->where('path', 'nuxbe-mcp(/.*)?');
Route::get('/{path}/.well-known/openid-configuration', [OAuthController::class, 'authorizationServerMetadata'])
    ->where('path', 'nuxbe-mcp(/.*)?');

Route::post('/oauth/register', [OAuthController::class, 'register'])->middleware('throttle:10,1');
Route::get('/oauth/authorize', [OAuthController::class, 'authorize'])->middleware(['web', 'throttle:20,1']);
Route::post('/oauth/authorize', [OAuthController::class, 'approve'])
    ->middleware(['web', 'throttle:20,1'])
    ->name('nuxbe-oauth.approve');
Route::post('/oauth/token', [OAuthController::class, 'token'])->middleware('throttle:10,1');
