<?php

namespace App\Http\Controllers\Dashboard;

use App\Enums\CompanyUserRole;
use App\Events\CompanyCreated;
use App\Http\Controllers\BaseController;
use App\Http\Requests\CompanyRequest;
use App\Http\Resources\CompanyResource;
use App\Models\Company;
use App\Services\Shared\FileService;
use Illuminate\Http\RedirectResponse;
use Illuminate\Support\Facades\Auth;
use Inertia\Response;

class CompanyController extends BaseController
{
    public function __construct(protected FileService $fileService) {}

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
            ->paginate(12)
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

        return inertia()->render('dashboard/companies/show', [
            'company' => CompanyResource::make($company)->resolve(),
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
}
