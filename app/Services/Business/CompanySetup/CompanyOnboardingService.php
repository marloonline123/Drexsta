<?php

namespace App\Services\Business\CompanySetup;

use App\Enums\CompanyUserRole;
use App\Events\CompanyCreated;
use App\Helpers\PermissionHelper;
use App\Models\Ability;
use App\Models\ApprovalPolicy;
use App\Models\Company;
use App\Models\Department;
use App\Models\EmploymentType;
use App\Models\JobTitle;
use App\Models\Permission;
use App\Models\Role;
use App\Models\User;
use App\Scopes\CompanyScope;
use App\Services\Shared\FileService;
use Illuminate\Http\UploadedFile;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;
use Illuminate\Validation\ValidationException;
use Spatie\Permission\PermissionRegistrar;

class CompanyOnboardingService
{
    public function __construct(
        protected FileService $fileService,
        protected AbilitiesSetup $abilitiesSetup,
        protected ApprovalPolicySetup $approvalPolicySetup,
    ) {}

    /**
     * Step 1: Create or update the company profile and auto-provision default roles, abilities, and policies.
     */
    public function saveCompanyStep(User $actor, array $data, ?Company $company = null, ?UploadedFile $logoFile = null): Company
    {
        return DB::transaction(function () use ($actor, $data, $company, $logoFile) {
            if ($logoFile) {
                $data['logo_path'] = $this->fileService->storeImage($logoFile, 'companies');
            }

            $this->ensureSystemPermissionsExist();

            unset($data['logo_image']);

            if ($company) {
                if ($company->name !== $data['name']) {
                    $data['slug'] = generateUniqueIdentifier(Company::class, $data['name'], ignoreId: $company->id, fallback: 'company');
                }
                $data['onboarding_step'] = max($company->onboarding_step ?? 1, 2);
                $company->update($data);

                // Ensure default roles exist if none were provisioned yet
                if (Role::where('company_id', $company->id)->doesntExist()) {
                    $this->provisionDefaultCompanyRoles($company);
                }

                return $company->fresh();
            }

            $data['slug'] = generateUniqueIdentifier(Company::class, $data['name'], fallback: 'company');
            $data['is_active'] = $data['is_active'] ?? true;
            $data['created_by'] = $actor->id;
            $data['onboarding_step'] = 2;
            $data['onboarding_completed_at'] = null;

            $company = Company::create($data);
            $actor->consumeCompanyCreationQuota();

            $this->provisionDefaultCompanyRoles($company);
            $this->abilitiesSetup->setupForCompany($company->id);
            $this->approvalPolicySetup->setupForCompany($company->id);

            return $company;
        });
    }

    /**
     * Step 2: Save customized roles and permission assignments for the company.
     *
     * @param array<int, array{id?: int|null, name: string, permissions?: array<int, string>}> $rolesData
     */
    public function saveRolesStep(Company $company, array $rolesData): void
    {
        DB::transaction(function () use ($company, $rolesData) {
            $this->ensureSystemPermissionsExist();

            $registrar = app(PermissionRegistrar::class);
            $previousTeamId = $registrar->getPermissionsTeamId();
            $registrar->setPermissionsTeamId($company->id);

            $keptRoleIds = [];

            foreach ($rolesData as $roleItem) {
                $name = trim($roleItem['name']);
                if ($name === '') {
                    continue;
                }

                $role = null;
                if (! empty($roleItem['id'])) {
                    $role = Role::where('company_id', $company->id)->find($roleItem['id']);
                }

                if (! $role) {
                    $role = Role::firstOrCreate([
                        'company_id' => $company->id,
                        'name' => $name,
                        'guard_name' => 'web',
                    ]);
                } elseif ($role->name !== 'CEO') {
                    $role->update(['name' => $name]);
                }

                $validPermissions = Permission::where('guard_name', 'web')
                    ->whereIn('name', $roleItem['permissions'] ?? [])
                    ->pluck('name')
                    ->all();

                $role->syncPermissions($validPermissions);
                $keptRoleIds[] = $role->id;
            }

            // Always preserve CEO role even if omitted, remove deleted draft roles
            Role::where('company_id', $company->id)
                ->where('name', '!=', 'CEO')
                ->when(! empty($keptRoleIds), fn ($q) => $q->whereNotIn('id', $keptRoleIds))
                ->delete();

            $registrar->setPermissionsTeamId($previousTeamId);
            $registrar->forgetCachedPermissions();

            $company->update([
                'onboarding_step' => max($company->onboarding_step ?? 2, 3),
            ]);
        });
    }

    /**
     * Step 3: Save company departments.
     *
     * @param array<int, array{id?: int|null, name: string, description?: string|null, annual_budget?: float|int|null}> $departmentsData
     */
    public function saveDepartmentsStep(Company $company, array $departmentsData): void
    {
        DB::transaction(function () use ($company, $departmentsData) {
            $keptIds = [];

            foreach ($departmentsData as $item) {
                $name = trim($item['name']);
                if ($name === '') {
                    continue;
                }

                $existing = Department::withoutGlobalScope(CompanyScope::class)
                    ->withTrashed()
                    ->where('company_id', $company->id)
                    ->where(function ($q) use ($item, $name) {
                        if (! empty($item['id'])) {
                            $q->where('id', $item['id'])->orWhere('name', $name);
                        } else {
                            $q->where('name', $name);
                        }
                    })
                    ->first();

                if ($existing) {
                    if ($existing->trashed()) {
                        $existing->restore();
                    }
                    $existing->update([
                        'name' => $name,
                        'slug' => generateScopedUniqueIdentifier(Department::class, $company->id, $name, ignoreId: $existing->id),
                        'description' => $item['description'] ?? null,
                        'annual_budget' => (float) ($item['annual_budget'] ?? 0),
                        'is_active' => true,
                    ]);
                    $keptIds[] = $existing->id;
                } else {
                    $created = Department::withoutGlobalScope(CompanyScope::class)->create([
                        'company_id' => $company->id,
                        'name' => $name,
                        'slug' => generateScopedUniqueIdentifier(Department::class, $company->id, $name),
                        'description' => $item['description'] ?? null,
                        'annual_budget' => (float) ($item['annual_budget'] ?? 0),
                        'is_active' => true,
                    ]);
                    $keptIds[] = $created->id;
                }
            }

            Department::withoutGlobalScope(CompanyScope::class)
                ->where('company_id', $company->id)
                ->when(! empty($keptIds), fn ($q) => $q->whereNotIn('id', $keptIds), fn ($q) => $q)
                ->when(empty($keptIds), fn ($q) => $q->whereRaw('1 = 1'))
                ->delete();

            $company->update([
                'onboarding_step' => max($company->onboarding_step ?? 3, 4),
            ]);
        });
    }

    /**
     * Step 4: Save company employment types.
     *
     * @param array<int, array{id?: int|null, name: string, description?: string|null}> $typesData
     */
    public function saveEmploymentTypesStep(Company $company, array $typesData): void
    {
        DB::transaction(function () use ($company, $typesData) {
            $keptIds = [];

            foreach ($typesData as $item) {
                $name = trim($item['name']);
                if ($name === '') {
                    continue;
                }

                $slug = $this->uniqueScopedSlug(EmploymentType::class, $company->id, $name, $item['id'] ?? null);

                $existing = EmploymentType::withoutGlobalScope(CompanyScope::class)
                    ->withTrashed()
                    ->where('company_id', $company->id)
                    ->where(function ($q) use ($item, $name) {
                        if (! empty($item['id'])) {
                            $q->where('id', $item['id'])->orWhere('name', $name);
                        } else {
                            $q->where('name', $name);
                        }
                    })
                    ->first();

                if ($existing) {
                    if ($existing->trashed()) {
                        $existing->restore();
                    }
                    $existing->update([
                        'name' => $name,
                        'slug' => generateScopedUniqueIdentifier(EmploymentType::class, $company->id, $name, ignoreId: $existing->id),
                        'description' => $item['description'] ?? null,
                        'is_active' => true,
                    ]);
                    $keptIds[] = $existing->id;
                } else {
                    $created = EmploymentType::withoutGlobalScope(CompanyScope::class)->create([
                        'company_id' => $company->id,
                        'name' => $name,
                        'slug' => generateScopedUniqueIdentifier(EmploymentType::class, $company->id, $name),
                        'description' => $item['description'] ?? null,
                        'is_active' => true,
                    ]);
                    $keptIds[] = $created->id;
                }
            }

            EmploymentType::withoutGlobalScope(CompanyScope::class)
                ->where('company_id', $company->id)
                ->when(! empty($keptIds), fn ($q) => $q->whereNotIn('id', $keptIds), fn ($q) => $q->whereRaw('1 = 1'))
                ->delete();

            $company->update([
                'onboarding_step' => max($company->onboarding_step ?? 4, 5),
            ]);
        });
    }

    /**
     * Step 5: Save company job titles.
     *
     * @param array<int, array{id?: int|null, title: string, description?: string|null}> $titlesData
     */
    public function saveJobTitlesStep(Company $company, array $titlesData): void
    {
        DB::transaction(function () use ($company, $titlesData) {
            $keptIds = [];

            foreach ($titlesData as $item) {
                $title = trim($item['title']);
                if ($title === '') {
                    continue;
                }

                $existing = JobTitle::withoutGlobalScope(CompanyScope::class)
                    ->withTrashed()
                    ->where('company_id', $company->id)
                    ->where(function ($q) use ($item, $title) {
                        if (! empty($item['id'])) {
                            $q->where('id', $item['id'])->orWhere('title', $title);
                        } else {
                            $q->where('title', $title);
                        }
                    })
                    ->first();

                if ($existing) {
                    if ($existing->trashed()) {
                        $existing->restore();
                    }
                    $existing->update([
                        'title' => $title,
                        'slug' => generateScopedUniqueIdentifier(JobTitle::class, $company->id, $title, ignoreId: $existing->id),
                        'description' => $item['description'] ?? null,
                        'is_active' => true,
                    ]);
                    $keptIds[] = $existing->id;
                } else {
                    $created = JobTitle::withoutGlobalScope(CompanyScope::class)->create([
                        'company_id' => $company->id,
                        'title' => $title,
                        'slug' => generateScopedUniqueIdentifier(JobTitle::class, $company->id, $title),
                        'description' => $item['description'] ?? null,
                        'is_active' => true,
                    ]);
                    $keptIds[] = $created->id;
                }
            }

            JobTitle::withoutGlobalScope(CompanyScope::class)
                ->where('company_id', $company->id)
                ->when(! empty($keptIds), fn ($q) => $q->whereNotIn('id', $keptIds), fn ($q) => $q->whereRaw('1 = 1'))
                ->delete();

            $company->update([
                'onboarding_step' => max($company->onboarding_step ?? 5, 6),
            ]);
        });
    }

    /**
     * Step 6: Save company approval abilities.
     *
     * @param array<int, array{id?: int|null, key: string, label: string, description?: string|null}> $abilitiesData
     */
    public function saveAbilitiesStep(Company $company, array $abilitiesData): void
    {
        DB::transaction(function () use ($company, $abilitiesData) {
            $keptIds = [];

            foreach ($abilitiesData as $item) {
                $key = trim($item['key']);
                $label = trim($item['label']);
                if ($key === '' || $label === '') {
                    continue;
                }

                $existing = Ability::withoutGlobalScope(CompanyScope::class)
                    ->where('company_id', $company->id)
                    ->where(function ($q) use ($item, $key) {
                        if (! empty($item['id'])) {
                            $q->where('id', $item['id'])->orWhere('key', $key);
                        } else {
                            $q->where('key', $key);
                        }
                    })
                    ->first();

                if ($existing) {
                    $existing->update([
                        'key' => $key,
                        'label' => $label,
                        'description' => $item['description'] ?? null,
                    ]);
                    $keptIds[] = $existing->id;
                } else {
                    $created = Ability::withoutGlobalScope(CompanyScope::class)->create([
                        'company_id' => $company->id,
                        'key' => $key,
                        'label' => $label,
                        'description' => $item['description'] ?? null,
                    ]);
                    $keptIds[] = $created->id;
                }
            }

            Ability::withoutGlobalScope(CompanyScope::class)
                ->where('company_id', $company->id)
                ->when(! empty($keptIds), fn ($q) => $q->whereNotIn('id', $keptIds))
                ->delete();

            $company->update([
                'onboarding_step' => max($company->onboarding_step ?? 6, 7),
            ]);
        });
    }

    /**
     * Step 7: Save company approval policies.
     *
     * @param array<int, array{id?: int|null, action: string, steps: array<int, string>}> $policiesData
     */
    public function saveApprovalPoliciesStep(Company $company, array $policiesData): void
    {
        DB::transaction(function () use ($company, $policiesData) {
            $keptIds = [];

            foreach ($policiesData as $item) {
                $action = trim($item['action']);
                $steps = array_values(array_filter(array_map('trim', $item['steps'] ?? [])));
                if ($action === '' || empty($steps)) {
                    continue;
                }

                $existing = ApprovalPolicy::withoutGlobalScope(CompanyScope::class)
                    ->where('company_id', $company->id)
                    ->where(function ($q) use ($item, $action) {
                        if (! empty($item['id'])) {
                            $q->where('id', $item['id'])->orWhere('action', $action);
                        } else {
                            $q->where('action', $action);
                        }
                    })
                    ->first();

                if ($existing) {
                    $existing->update([
                        'action' => $action,
                        'steps' => $steps,
                    ]);
                    $keptIds[] = $existing->id;
                } else {
                    $created = ApprovalPolicy::withoutGlobalScope(CompanyScope::class)->create([
                        'company_id' => $company->id,
                        'action' => $action,
                        'steps' => $steps,
                    ]);
                    $keptIds[] = $created->id;
                }
            }

            ApprovalPolicy::withoutGlobalScope(CompanyScope::class)
                ->where('company_id', $company->id)
                ->when(! empty($keptIds), fn ($q) => $q->whereNotIn('id', $keptIds))
                ->delete();

            $company->update([
                'onboarding_step' => max($company->onboarding_step ?? 7, 8),
            ]);
        });
    }

    /**
     * Step 8: Assign an existing user or newly created user as company CEO / Manager and complete onboarding.
     */
    public function completeOnboarding(Company $company, User $actor, array $payload): User
    {
        return DB::transaction(function () use ($company, $actor, $payload) {
            if (($payload['mode'] ?? 'existing') === 'create') {
                $username = ! empty($payload['username'])
                    ? trim($payload['username'])
                    : generateUniqueIdentifier(User::class, $payload['name'], column: 'username', separator: '.', fallback: 'user');

                $owner = User::create([
                    'name' => $payload['name'],
                    'username' => $username,
                    'email' => $payload['email'],
                    'phone' => $payload['phone'] ?? null,
                    'password' => Hash::make($payload['password']),
                    'active_company_id' => $company->id,
                    'email_verified_at' => now(),
                    'is_active' => true,
                ]);
            } else {
                $owner = User::findOrFail($payload['user_id']);
                if ($owner->isSystemAdmin()) {
                    throw ValidationException::withMessages([
                        'user_id' => 'A System Admin cannot be assigned as a company CEO.',
                    ]);
                }
                if (! $owner->active_company_id) {
                    $owner->update(['active_company_id' => $company->id]);
                }
            }

            // Attach or update owner in company_user with role = manager
            if ($company->users()->where('users.id', $owner->id)->exists()) {
                $company->users()->updateExistingPivot($owner->id, [
                    'role' => CompanyUserRole::MANAGER->value,
                    'is_active' => true,
                    'joined_at' => now(),
                    'left_at' => null,
                ]);
            } else {
                $company->users()->attach($owner->id, [
                    'role' => CompanyUserRole::MANAGER->value,
                    'is_active' => true,
                    'joined_at' => now(),
                ]);
            }

            // Ensure the actor who created the company can switch to & manage it if they have no active company yet
            if ($actor->id !== $owner->id && ! $company->users()->where('users.id', $actor->id)->exists()) {
                $company->users()->attach($actor->id, [
                    'role' => CompanyUserRole::MANAGER->value,
                    'is_active' => true,
                    'joined_at' => now(),
                ]);
            }

            // Assign company-scoped CEO role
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

            // Ensure a company only ever has one CEO
            DB::table('model_has_roles')
                ->where('role_id', $ceoRole->id)
                ->where('company_id', $company->id)
                ->where('model_type', User::class)
                ->where('model_id', '!=', $owner->id)
                ->delete();

            $owner->unsetRelation('roles')->unsetRelation('permissions');
            $owner->assignRole($ceoRole);

            // Optional department & job title linkage
            if (! empty($payload['department_id'])) {
                $departmentExists = Department::withoutGlobalScope(CompanyScope::class)
                    ->where('company_id', $company->id)
                    ->where('id', $payload['department_id'])
                    ->exists();

                if ($departmentExists) {
                    $owner->departments()->syncWithoutDetaching([
                        $payload['department_id'] => [
                            'company_id' => $company->id,
                            'role' => 'manager',
                        ],
                    ]);
                }
            }

            if (! empty($payload['job_title_id'])) {
                $titleExists = JobTitle::withoutGlobalScope(CompanyScope::class)
                    ->where('company_id', $company->id)
                    ->where('id', $payload['job_title_id'])
                    ->exists();

                if ($titleExists) {
                    $owner->jobTitles()->syncWithoutDetaching([
                        $payload['job_title_id'] => [
                            'company_id' => $company->id,
                        ],
                    ]);
                }
            }

            $company->update([
                'onboarding_step' => 8,
                'onboarding_completed_at' => now(),
            ]);

            // Activate this company on the current user so they land seamlessly on its dashboard
            $actor->update(['active_company_id' => $company->id]);

            $registrar->setPermissionsTeamId($actor->active_company_id);
            $registrar->forgetCachedPermissions();

            event(new CompanyCreated($company));

            return $owner;
        });
    }

    protected function ensureSystemPermissionsExist(): void
    {
        foreach (PermissionHelper::all() as $permissionName) {
            Permission::firstOrCreate([
                'name' => $permissionName,
                'guard_name' => 'web',
            ]);
        }
    }

    protected function provisionDefaultCompanyRoles(Company $company): void
    {
        $registrar = app(PermissionRegistrar::class);
        $previousTeamId = $registrar->getPermissionsTeamId();
        $registrar->setPermissionsTeamId($company->id);

        foreach (config('onboarding.default_roles', []) as $roleConfig) {
            $role = Role::firstOrCreate([
                'company_id' => $company->id,
                'name' => $roleConfig['name'],
                'guard_name' => 'web',
            ]);

            $validPermissions = Permission::where('guard_name', 'web')
                ->whereIn('name', $roleConfig['permissions'] ?? [])
                ->pluck('name')
                ->all();

            $role->syncPermissions($validPermissions);
        }

        $registrar->setPermissionsTeamId($previousTeamId);
        $registrar->forgetCachedPermissions();
    }
}
