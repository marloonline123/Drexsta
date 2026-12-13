<?php

namespace App\Policies;

use App\Models\Company;
use App\Models\User;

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

    public function restore(User $user, Company $company): bool
    {
        return false;
    }

    public function forceDelete(User $user, Company $company): bool
    {
        return false;
    }
}
