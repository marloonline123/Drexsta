<?php

namespace App\Http\Middleware;

use App\Models\Company;
use App\Models\User;
use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

class EnsureCompanyOnboarding
{
    /**
     * Redirect to the multi-step onboarding wizard when no completed company exists
     * and at least one user in the database holds the 'companies.create' permission.
     */
    public function handle(Request $request, Closure $next): Response
    {
        $user = $request->user();

        if (! $user) {
            return $next($request);
        }

        if (
            $request->routeIs('companies.onboarding.*')
            || $request->routeIs('logout')
            || $request->routeIs('locale.set')
            || $request->routeIs('verification.*')
        ) {
            return $next($request);
        }

        // Fast exit once at least one company has completed onboarding
        if (Company::withoutGlobalScopes()->whereNotNull('onboarding_completed_at')->exists()) {
            return $next($request);
        }

        if (! $this->databaseHasCompanyCreator()) {
            return $next($request);
        }

        if ($user->hasSystemOrCompanyPermission('companies.create')) {
            return redirect()->route('companies.onboarding.show');
        }

        return redirect()->route('companies.onboarding.pending');
    }

    protected function databaseHasCompanyCreator(): bool
    {
        return User::query()
            ->where(function ($query) {
                $query->whereExists(function ($sub) {
                    $sub->selectRaw('1')
                        ->from('model_has_permissions')
                        ->join('permissions', 'permissions.id', '=', 'model_has_permissions.permission_id')
                        ->whereColumn('model_has_permissions.model_id', 'users.id')
                        ->where('model_has_permissions.model_type', User::class)
                        ->where('permissions.name', 'companies.create');
                })->orWhereExists(function ($sub) {
                    $sub->selectRaw('1')
                        ->from('model_has_roles')
                        ->join('role_has_permissions', 'model_has_roles.role_id', '=', 'role_has_permissions.role_id')
                        ->join('permissions', 'permissions.id', '=', 'role_has_permissions.permission_id')
                        ->whereColumn('model_has_roles.model_id', 'users.id')
                        ->where('model_has_roles.model_type', User::class)
                        ->where('permissions.name', 'companies.create');
                });
            })
            ->exists();
    }
}
