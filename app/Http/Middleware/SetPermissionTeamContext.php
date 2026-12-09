<?php

namespace App\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Spatie\Permission\PermissionRegistrar;
use Symfony\Component\HttpFoundation\Response;

class SetPermissionTeamContext
{
    public function handle(Request $request, Closure $next): Response
    {
        $user = $request->user();

        app(PermissionRegistrar::class)->setPermissionsTeamId($user?->active_company_id);

        return $next($request);
    }
}
