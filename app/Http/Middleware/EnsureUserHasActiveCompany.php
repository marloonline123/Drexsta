<?php

namespace App\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

class EnsureUserHasActiveCompany
{
    /**
     * Handle an incoming request.
     *
     * @param  \Closure(\Illuminate\Http\Request): (\Symfony\Component\HttpFoundation\Response)  $next
     */
    public function handle(Request $request, Closure $next): Response
    {
        $user = $request->user();
        if (! $user) {
            return redirect()->route('select-company.show');
        }

        if ($user->isSystemAdmin()) {
            return $next($request);
        }

        if (! $user->active_company_id) {
            return redirect()->route('select-company.show');
        }
        return $next($request);
    }
}
