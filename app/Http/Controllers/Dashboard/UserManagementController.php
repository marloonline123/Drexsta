<?php

namespace App\Http\Controllers\Dashboard;

use App\Http\Controllers\BaseController;
use App\Http\Requests\Users\StoreUserRequest;
use App\Http\Requests\Users\UpdateCompanyCreationPermissionRequest;
use App\Models\Company;
use App\Models\User;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Hash;
use Inertia\Inertia;
use Inertia\Response;

class UserManagementController extends BaseController
{
    public function index(Request $request): Response
    {
        abort_unless($request->user()?->isSystemAdmin(), 403);

        $search = trim((string) $request->query('search', ''));
        $permissionFilter = (string) $request->query('permission', 'all');

        $users = User::query()
            ->when($search !== '', function ($query) use ($search) {
                $query->where(function ($q) use ($search) {
                    $q->where('name', 'like', "%{$search}%")
                        ->orWhere('email', 'like', "%{$search}%")
                        ->orWhere('username', 'like', "%{$search}%");
                });
            })
            ->when($permissionFilter !== '' && $permissionFilter !== 'all', function ($query) use ($permissionFilter) {
                if ($permissionFilter === 'can_create') {
                    $query->whereHas('permissions', fn ($p) => $p->where('name', 'companies.create'));
                } elseif ($permissionFilter === 'limited') {
                    $query->whereHas('permissions', fn ($p) => $p->where('name', 'companies.create'))
                        ->where('company_creation_remaining', '>', 0);
                } elseif ($permissionFilter === 'unlimited') {
                    $query->whereHas('permissions', fn ($p) => $p->where('name', 'companies.create'))
                        ->whereNull('company_creation_remaining');
                } elseif ($permissionFilter === 'none') {
                    $query->whereDoesntHave('permissions', fn ($p) => $p->where('name', 'companies.create'));
                }
            })
            ->latest()
            ->paginate(15)
            ->withQueryString();

        $createdCounts = Company::withoutGlobalScopes()
            ->selectRaw('created_by, COUNT(*) as total')
            ->groupBy('created_by')
            ->pluck('total', 'created_by');

        $users->getCollection()->transform(function (User $u) use ($createdCounts) {
            return [
                'id' => $u->id,
                'name' => $u->name,
                'username' => $u->username,
                'email' => $u->email,
                'phone' => $u->phone,
                'is_active' => $u->is_active,
                'is_system_admin' => $u->isSystemAdmin(),
                'can_create_company' => $u->hasSystemOrCompanyPermission('companies.create'),
                'company_creation_remaining' => $u->company_creation_remaining,
                'companies_created_count' => (int) ($createdCounts[$u->id] ?? 0),
                'created_at' => $u->created_at?->format('Y-m-d'),
            ];
        });

        return Inertia::render('dashboard/users/index', [
            'users' => $users,
            'filters' => [
                'search' => $search,
            ],
        ]);
    }

    public function store(StoreUserRequest $request): RedirectResponse
    {
        $validated = $request->validated();

        $username = ! empty($validated['username'])
            ? trim($validated['username'])
            : generateUniqueIdentifier(User::class, $validated['name'], column: 'username', separator: '.', fallback: 'user');

        $user = User::create([
            'name' => $validated['name'],
            'username' => $username,
            'email' => $validated['email'],
            'phone' => $validated['phone'] ?? null,
            'password' => Hash::make($validated['password']),
            'email_verified_at' => now(),
            'is_active' => true,
            'company_creation_remaining' => 0,
        ]);

        if ($request->boolean('can_create_company')) {
            $limit = ($validated['quota_mode'] ?? 'unlimited') === 'limited'
                ? (int) $validated['company_creation_limit']
                : null;
            $user->grantCompanyCreationPermission($limit);
        }

        return back()->with('success', 'User registered successfully.');
    }

    public function updateCompanyPermission(UpdateCompanyCreationPermissionRequest $request, User $user): RedirectResponse
    {
        $validated = $request->validated();

        if ($request->boolean('can_create_company')) {
            $limit = ($validated['quota_mode'] ?? 'unlimited') === 'limited'
                ? (int) $validated['company_creation_limit']
                : null;
            $user->grantCompanyCreationPermission($limit);
        } else {
            $user->revokeCompanyCreationPermission();
        }

        return back()->with('success', 'Company creation permission updated.');
    }
}
