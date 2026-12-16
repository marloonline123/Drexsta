<?php

namespace App\Policies;

use App\Models\Company;
use App\Models\User;
use Spatie\Permission\Exceptions\PermissionDoesNotExist;
use Spatie\Permission\PermissionRegistrar;

class CompanyPolicy
{
    public function viewAny(User $user): bool
    {
        return $user->hasSystemOrCompanyPermission('companies.view')
            || $user->hasSystemOrCompanyPermission('companies.create');
    }

    public function view(User $user, Company $company): bool
    {
        return $user->isSystemAdmin()
            || $user->hasSystemOrCompanyPermission('companies.view')
            || $company->created_by === $user->id;
    }

    public function create(User $user): bool
    {
        if (! $user->hasSystemOrCompanyPermission('companies.create')) {
            return false;
        }

        if ($user->company_creation_remaining !== null && $user->company_creation_remaining <= 0) {
            return false;
        }

        return true;
    }

    public function update(User $user, Company $company): bool
    {
        return $user->hasSystemOrCompanyPermission('companies.edit')
            || (! $company->isOnboardingComplete() && ($company->created_by === $user->id || $user->hasSystemOrCompanyPermission('companies.create')));
    }

    public function delete(User $user, Company $company): bool
    {
        return $user->hasSystemOrCompanyPermission('companies.delete');
    }

    public function assignCeo(User $user, Company $company): bool
    {
        if ($user->isSystemAdmin()) {
            return true;
        }

        $registrar = app(PermissionRegistrar::class);
        $originalTeamId = $registrar->getPermissionsTeamId();

        $permission = system_permissions('companies')->assign_ceo ?? 'companies.assign_ceo';

        try {
            $registrar->setPermissionsTeamId(null);
            $globalClone = clone $user;
            $globalClone->unsetRelation('roles')->unsetRelation('permissions');
            if ($globalClone->hasPermissionTo($permission)) {
                return true;
            }

            $registrar->setPermissionsTeamId($company->id);
            $companyClone = clone $user;
            $companyClone->unsetRelation('roles')->unsetRelation('permissions');

            return $companyClone->hasPermissionTo($permission);
        } catch (PermissionDoesNotExist) {
            return false;
        } finally {
            $registrar->setPermissionsTeamId($originalTeamId);
        }
    }

    public function restore(User $user, Company $company): bool
    {
        return false;
    }

    public function forceDelete(User $user, Company $company): bool
    {
        return false;
    }
}
