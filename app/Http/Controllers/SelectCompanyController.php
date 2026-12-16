<?php

namespace App\Http\Controllers;

use App\Http\Resources\CompanyResource;
use App\Models\Company;
use Illuminate\Http\Request;

class SelectCompanyController extends Controller
{
    public function select()
    {
        $companies = request()->user()->companies()
            ->whereNotNull('companies.onboarding_completed_at')
            ->with('jobTitles', 'users')
            ->active(column: 'companies.is_active')
            ->get();
        return inertia('select-company', [
            'companies' => CompanyResource::collection($companies)->resolve(),
            'canCreateCompany' => request()->user()->can('create', Company::class),
        ]);
    }

    public function save(Company $company)
    {
        $user = request()->user();
        $company->load('users');
        if (! $company->users->contains($user->id)) {
            abort(403);
        }

        $user->active_company_id = $company->id;
        $user->save();

        return redirect()
            ->back()
            ->with('success', 'Company switched successfully. You are now working for: ' . $company->name);
    }
}
