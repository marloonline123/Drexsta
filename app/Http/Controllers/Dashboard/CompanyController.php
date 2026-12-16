<?php

namespace App\Http\Controllers\Dashboard;

use App\Enums\CompanyUserRole;
use App\Events\CompanyCreated;
use App\Helpers\PermissionHelper;
use App\Http\Controllers\BaseController;
use App\Http\Requests\Companies\AssignCompanyCeoRequest;
use App\Http\Requests\CompanyRequest;
use App\Http\Resources\CompanyResource;
use App\Models\Company;
use App\Models\Permission;
use App\Models\Role;
use App\Models\User;
use App\Scopes\CompanyScope;
use App\Services\Shared\FileService;
use Illuminate\Http\RedirectResponse;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Storage;
use Illuminate\Validation\ValidationException;
use Inertia\Response;
use Spatie\Permission\PermissionRegistrar;

class CompanyController extends BaseController
{
    public function __construct(protected FileService $fileService)
    {
        parent::__construct();
    }

    /**
     * Display a listing of the companies (including incomplete onboarding drafts).
     */
    public function index(): Response
    {
        $this->authorize('viewAny', Company::class);
        $user = Auth::user();

        $companies = Company::query()
            ->when(! $user->isSystemAdmin(), function ($query) use ($user) {
                $query->where(function ($q) use ($user) {
                    $q->whereHas('managers', fn ($m) => $m->where('users.id', $user->id))
                        ->orWhere('created_by', $user->id);
                });
            })
            ->with('employees')
            ->search(request('search'), ['name', 'industry', 'email', 'phone'])
            ->filterBy('companies.is_active', request()->has('status') && request('status') !== 'all' ? request('status') === 'active' : null)
            ->latest()
            ->paginate($this->perPage)
            ->withQueryString();

        $employeesCount = $user->isSystemAdmin()
            ? Company::withoutGlobalScopes()->withCount(['employees'])->get()->sum('employees_count')
            : $user->companies()->withCount(['employees'])->get()->sum('employees_count');

        $companiesResource = CompanyResource::collection($companies)
            ->additional(['meta' => ['employees_count' => $employeesCount]]);

        return inertia()->render('dashboard/companies/index', [
            'companies' => $companiesResource,
        ]);
    }

    /**
     * Redirect company creation to the multi-step onboarding wizard.
     */
    public function create(): RedirectResponse
    {
        $this->authorize('create', Company::class);

        return to_route('companies.onboarding.show');
    }

    /**
     * Store a newly created Company.
     */
    public function store(CompanyRequest $request): RedirectResponse
    {
        $this->authorize('create', Company::class);
        $data = $request->validated();
        $data['slug'] = generateUniqueIdentifier(Company::class, $data['name'], fallback: 'company');
        $data['created_by'] = Auth::id();
        $data['onboarding_step'] = 8;
        $data['onboarding_completed_at'] = now();

        if ($request->hasFile('logo_image')) {
            $data['logo_path'] = $this->fileService->storeImage($request->file('logo_image'), 'companies');
        }

        $company = Company::create($data);
        Auth::user()?->consumeCompanyCreationQuota();
        $company->users()->attach(Auth::id(), [
            'role' => CompanyUserRole::MANAGER->value,
            'is_active' => true,
            'joined_at' => now(),
        ]);

        event(new CompanyCreated($company));

        return to_route('dashboard.companies.index')->with('success', 'Company created successfully.');
    }

    /**
     * Display the specified company.
     */
    public function show(Company $company): Response|RedirectResponse
    {
        $this->authorize('view', $company);

        if (! $company->isOnboardingComplete() && Auth::user()?->can('update', $company)) {
            return to_route('companies.onboarding.show', $company);
        }

        $company->load('employees');

        $ceo = $company->ceo();
        $ceoDetails = null;

        if ($ceo) {
            $pivotRecord = $company->users()->where('users.id', $ceo->id)->first()?->pivot;
            $jobTitles = $ceo->jobTitles()
                ->withoutGlobalScope(CompanyScope::class)
                ->wherePivot('company_id', $company->id)
                ->pluck('title')
                ->values()
                ->all();
            $departments = $ceo->departments()
                ->withoutGlobalScope(CompanyScope::class)
                ->wherePivot('company_id', $company->id)
                ->pluck('name')
                ->values()
                ->all();

            $ceoDetails = [
                'id' => $ceo->id,
                'name' => $ceo->name,
                'username' => $ceo->username,
                'email' => $ceo->email,
                'phone' => $ceo->phone,
                'profile_photo_url' => $ceo->profile_photo_path
                    ? Storage::disk(config('filesystems.default'))->url($ceo->profile_photo_path)
                    : null,
                'joined_at' => $pivotRecord?->joined_at
                    ? \Carbon\Carbon::parse($pivotRecord->joined_at)->format('Y-m-d')
                    : $ceo->created_at?->format('Y-m-d'),
                'job_titles' => $jobTitles,
                'departments' => $departments,
            ];
        }

        $canAssignCeo = (bool) Auth::user()?->can('assignCeo', $company);
        $availableUsers = $canAssignCeo
            ? User::query()
                ->whereDoesntHave('roles', fn ($q) => $q->where('name', 'System Admin')->whereNull('roles.company_id'))
                ->select(['id', 'name', 'username', 'email', 'phone'])
                ->orderBy('name')
                ->limit(150)
                ->get()
            : [];

        return inertia()->render('dashboard/companies/show', [
            'company' => CompanyResource::make($company)->resolve(),
            'ceo' => $ceoDetails,
            'canAssignCeo' => $canAssignCeo,
            'availableUsers' => $availableUsers,
        ]);
    }

    /**
     * Show the form for editing the specified company.
     * Redirects to onboarding wizard if company onboarding has not been completed yet.
     */
    public function edit(Company $company): Response|RedirectResponse
    {
        $this->authorize('update', $company);

        if (! $company->isOnboardingComplete()) {
            return to_route('companies.onboarding.show', $company);
        }

        return inertia()->render('dashboard/companies/edit', [
            'company' => CompanyResource::make($company)->resolve(),
        ]);
    }

    /**
     * Update the specified company in storage.
     */
    public function update(CompanyRequest $request, Company $company): RedirectResponse
    {
        $this->authorize('update', $company);
        $data = $request->validated();

        if ($request->hasFile('logo_image')) {
            $data['logo_path'] = $this->fileService->storeImage($request->file('logo_image'), 'companies');
        }

        $company->update($data);

        return back()->with('success', 'Company updated successfully.');
    }

    /**
     * Remove the specified company from storage.
     */
    public function destroy(Company $company): RedirectResponse
    {
        $this->authorize('delete', $company);
        $company->delete();

        return back()->with('success', 'Company deleted successfully.');
    }

    /**
     * Assign or replace the CEO / Owner of the specified company.
     */
    public function assignCeo(AssignCompanyCeoRequest $request, Company $company): RedirectResponse
    {
        $this->authorize('assignCeo', $company);
        $validated = $request->validated();

        DB::transaction(function () use ($company, $validated) {
            foreach (PermissionHelper::all() as $permissionName) {
                Permission::firstOrCreate([
                    'name' => $permissionName,
                    'guard_name' => 'web',
                ]);
            }

            if (($validated['mode'] ?? 'existing') === 'create') {
                $username = ! empty($validated['username'])
                    ? trim($validated['username'])
                    : generateUniqueIdentifier(User::class, $validated['name'], column: 'username', separator: '.', fallback: 'user');

                $newCeo = User::create([
                    'name' => $validated['name'],
                    'username' => $username,
                    'email' => $validated['email'],
                    'phone' => $validated['phone'] ?? null,
                    'password' => Hash::make($validated['password']),
                    'active_company_id' => $company->id,
                    'email_verified_at' => now(),
                    'is_active' => true,
                ]);
            } else {
                $newCeo = User::findOrFail($validated['user_id']);
                if ($newCeo->isSystemAdmin()) {
                    throw ValidationException::withMessages([
                        'user_id' => 'A System Admin cannot be assigned as a company CEO.',
                    ]);
                }
                if (! $newCeo->active_company_id) {
                    $newCeo->update(['active_company_id' => $company->id]);
                }
            }

            if ($company->users()->where('users.id', $newCeo->id)->exists()) {
                $company->users()->updateExistingPivot($newCeo->id, [
                    'role' => CompanyUserRole::MANAGER->value,
                    'is_active' => true,
                    'joined_at' => now(),
                    'left_at' => null,
                ]);
            } else {
                $company->users()->attach($newCeo->id, [
                    'role' => CompanyUserRole::MANAGER->value,
                    'is_active' => true,
                    'joined_at' => now(),
                ]);
            }

            $registrar = app(PermissionRegistrar::class);
            $previousTeamId = $registrar->getPermissionsTeamId();
            $registrar->setPermissionsTeamId($company->id);

            $ceoRole = Role::firstOrCreate([
                'company_id' => $company->id,
                'name' => 'CEO',
                'guard_name' => 'web',
            ]);

            if ($ceoRole->permissions()->count() === 0) {
                $ceoPreset = collect(config('onboarding.default_roles', []))->firstWhere('name', 'CEO');
                if ($ceoPreset && ! empty($ceoPreset['permissions'])) {
                    $ceoRole->syncPermissions($ceoPreset['permissions']);
                }
            }

            // Transfer CEO role for this company exclusively to the newly assigned CEO
            DB::table('model_has_roles')
                ->where('role_id', $ceoRole->id)
                ->where('company_id', $company->id)
                ->where('model_type', User::class)
                ->where('model_id', '!=', $newCeo->id)
                ->delete();

            $newCeo->unsetRelation('roles')->unsetRelation('permissions');
            $newCeo->assignRole($ceoRole);

            $registrar->setPermissionsTeamId($previousTeamId);
            $registrar->forgetCachedPermissions();
        });

        return back()->with('success', 'Company CEO / Owner assigned successfully.');
    }
}
