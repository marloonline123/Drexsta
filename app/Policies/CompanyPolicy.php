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
        return $user->hasSystemOrCompanyPermission('companies.view')
            || $company->created_by === $user->id;
    }

    public function create(User $user): bool
    {
        return $user->hasSystemOrCompanyPermission('companies.create');
    }

    public function update(User $user, Company $company): bool
    {
        return $user->hasSystemOrCompanyPermission('companies.edit')
            || (! $company->isOnboardingComplete() && $user->hasSystemOrCompanyPermission('companies.create'));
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
