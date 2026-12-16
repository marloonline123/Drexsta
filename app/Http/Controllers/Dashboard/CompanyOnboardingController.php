<?php

namespace App\Http\Controllers\Dashboard;

use App\Http\Controllers\BaseController;
use App\Http\Requests\Onboarding\CompleteOnboardingRequest;
use App\Http\Requests\Onboarding\SaveAbilitiesRequest;
use App\Http\Requests\Onboarding\SaveApprovalPoliciesRequest;
use App\Http\Requests\Onboarding\SaveCompanyRequest;
use App\Http\Requests\Onboarding\SaveDepartmentsRequest;
use App\Http\Requests\Onboarding\SaveEmploymentTypesRequest;
use App\Http\Requests\Onboarding\SaveJobTitlesRequest;
use App\Http\Requests\Onboarding\SaveRolesRequest;
use App\Http\Resources\CompanyResource;
use App\Models\Ability;
use App\Models\ApprovalPolicy;
use App\Models\Company;
use App\Models\Department;
use App\Models\EmploymentType;
use App\Models\JobTitle;
use App\Models\Role;
use App\Models\User;
use App\Scopes\CompanyScope;
use App\Services\Business\CompanySetup\CompanyOnboardingService;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Inertia\Inertia;
use Inertia\Response;

class CompanyOnboardingController extends BaseController
{
    public function __construct(
        protected CompanyOnboardingService $onboardingService
    ) {}

    /**
     * Shown to authenticated users who do not have 'companies.create' while the first company is not set up yet.
     */
    public function pending(): Response|RedirectResponse
    {
        if (Company::withoutGlobalScopes()->whereNotNull('onboarding_completed_at')->exists()) {
            return redirect()->route('dashboard.index');
        }

        if (Auth::user()?->hasSystemOrCompanyPermission('companies.create')) {
            return redirect()->route('companies.onboarding.show');
        }

        return Inertia::render('dashboard/companies/workspace-setup-pending');
    }

    /**
     * Render the multi-step onboarding wizard (resuming any incomplete draft automatically unless ?fresh=1).
     */
    public function show(Request $request, ?Company $company = null): Response|RedirectResponse
    {
        $user = $request->user();

        if ($company) {
            $this->authorize('update', $company);
            if ($company->isOnboardingComplete()) {
                return redirect()->route('dashboard.companies.edit', $company);
            }
        } else {
            $this->authorize('create', Company::class);

            if (! $request->boolean('fresh')) {
                $draft = Company::withoutGlobalScopes()
                    ->whereNull('deleted_at')
                    ->whereNull('onboarding_completed_at')
                    ->where(function ($q) use ($user) {
                        $q->where('created_by', $user->id)
                            ->orWhereRaw('NOT EXISTS (SELECT 1 FROM companies c2 WHERE c2.onboarding_completed_at IS NOT NULL AND c2.deleted_at IS NULL)');
                    })
                    ->latest('updated_at')
                    ->first();

                if ($draft) {
                    return redirect()->route('companies.onboarding.show', ['company' => $draft->slug]);
                }
            }
        }

        $maxUnlockedStep = $company ? max(2, min(8, (int) $company->onboarding_step)) : 1;
        $requestedStep = (int) $request->query('step', $maxUnlockedStep);
        $currentStep = $company
            ? max(1, min($maxUnlockedStep, $requestedStep))
            : 1;

        $isInitialSystemOnboarding = ! Company::withoutGlobalScopes()
            ->whereNotNull('onboarding_completed_at')
            ->exists();

        // Draft count for switching or starting a fresh draft
        $incompleteDrafts = Company::withoutGlobalScopes()
            ->whereNull('deleted_at')
            ->whereNull('onboarding_completed_at')
            ->where('created_by', $user->id)
            ->latest('updated_at')
            ->get();

        return Inertia::render('dashboard/companies/onboarding', [
            'company' => $company ? CompanyResource::make($company)->resolve() : null,
            'currentStep' => $currentStep,
            'maxUnlockedStep' => $maxUnlockedStep,
            'isInitialSystemOnboarding' => $isInitialSystemOnboarding,
            'incompleteDrafts' => $incompleteDrafts,
            'savedRoles' => $company ? $company->roles()->with('permissions:id,name')->get()->map(fn (Role $role) => [
                    'id' => $role->id,
                    'name' => $role->name,
                    'permissions' => $role->permissions->pluck('name')->values()->all(),
                ]) : [],
            'savedDepartments' => $company ? $company->departments : [],
            'savedEmploymentTypes' => $company ? $company->employmentTypes : [],
            'savedJobTitles' => $company ? $company->jobTitles()->withoutGlobalScope(CompanyScope::class)->get(['id', 'title', 'description']) : [],
            'savedAbilities' => $company ? $company->abilities()->withoutGlobalScope(CompanyScope::class)->orderBy('id')->get(['id', 'key', 'label', 'description']) : [],
            'savedApprovalPolicies' => $company ? $company->approvalPolicies()->withoutGlobalScope(CompanyScope::class)->orderBy('id')->get(['id', 'action', 'steps']) : [],
            'presets' => config('onboarding'),
            'permissionGroups' => config('permissions'),
            'existingUsers' => User::query()
                ->whereDoesntHave('roles', fn ($q) => $q->where('name', 'System Admin')->whereNull('company_id'))
                ->select(['id', 'name', 'username', 'email', 'phone'])
                ->orderBy('name')
                ->limit(100)
                ->get(),
        ]);
    }

    /**
     * Step 1: Create or update company profile.
     */
    public function saveCompany(SaveCompanyRequest $request, ?Company $company = null): RedirectResponse
    {
        if ($company) {
            $this->authorize('update', $company);
        } else {
            $this->authorize('create', Company::class);
        }

        $validated = $request->validated();
        $validated['is_active'] = $request->boolean('is_active', true);

        $savedCompany = $this->onboardingService->saveCompanyStep(
            $request->user(),
            $validated,
            $company,
            $request->file('logo_image')
        );

        return redirect()
            ->route('companies.onboarding.show', ['company' => $savedCompany->slug, 'step' => 2])
            ->with('success', __('onboarding.messages.companySaved'));
    }

    /**
     * Step 2: Save roles & permission selections.
     */
    public function saveRoles(SaveRolesRequest $request, Company $company): RedirectResponse
    {
        $this->authorize('update', $company);

        $validated = $request->validated();

        $this->onboardingService->saveRolesStep($company, $validated['roles']);

        return redirect()
            ->route('companies.onboarding.show', ['company' => $company->slug, 'step' => 3])
            ->with('success', __('onboarding.messages.rolesSaved'));
    }

    /**
     * Step 3: Save departments.
     */
    public function saveDepartments(SaveDepartmentsRequest $request, Company $company): RedirectResponse
    {
        $this->authorize('update', $company);

        $validated = $request->validated();

        $this->onboardingService->saveDepartmentsStep($company, $validated['departments']);

        return redirect()
            ->route('companies.onboarding.show', ['company' => $company->slug, 'step' => 4])
            ->with('success', __('onboarding.messages.departmentsSaved'));
    }

    /**
     * Step 4: Save employment types.
     */
    public function saveEmploymentTypes(SaveEmploymentTypesRequest $request, Company $company): RedirectResponse
    {
        $this->authorize('update', $company);

        $validated = $request->validated();

        $this->onboardingService->saveEmploymentTypesStep($company, $validated['employment_types']);

        return redirect()
            ->route('companies.onboarding.show', ['company' => $company->slug, 'step' => 5])
            ->with('success', __('onboarding.messages.employmentTypesSaved'));
    }

    /**
     * Step 5: Save job titles.
     */
    public function saveJobTitles(SaveJobTitlesRequest $request, Company $company): RedirectResponse
    {
        $this->authorize('update', $company);

        $validated = $request->validated();

        $this->onboardingService->saveJobTitlesStep($company, $validated['job_titles']);

        return redirect()
            ->route('companies.onboarding.show', ['company' => $company->slug, 'step' => 6])
            ->with('success', __('onboarding.messages.jobTitlesSaved'));
    }

    /**
     * Step 6: Save approval abilities.
     */
    public function saveAbilities(SaveAbilitiesRequest $request, Company $company): RedirectResponse
    {
        $this->authorize('update', $company);

        $validated = $request->validated();

        $this->onboardingService->saveAbilitiesStep($company, $validated['abilities']);

        return redirect()
            ->route('companies.onboarding.show', ['company' => $company->slug, 'step' => 7])
            ->with('success', __('onboarding.messages.abilitiesSaved'));
    }

    /**
     * Step 7: Save approval policies.
     */
    public function saveApprovalPolicies(SaveApprovalPoliciesRequest $request, Company $company): RedirectResponse
    {
        $this->authorize('update', $company);

        $validated = $request->validated();

        $this->onboardingService->saveApprovalPoliciesStep($company, $validated['policies']);

        return redirect()
            ->route('companies.onboarding.show', ['company' => $company->slug, 'step' => 8])
            ->with('success', __('onboarding.messages.approvalPoliciesSaved'));
    }

    /**
     * Step 8: Assign existing or new user as CEO / Manager and finalize company onboarding.
     */
    public function complete(CompleteOnboardingRequest $request, Company $company): RedirectResponse
    {
        $this->authorize('update', $company);

        $validated = $request->validated();

        $this->onboardingService->completeOnboarding($company, $request->user(), $validated);

        return redirect()
            ->route('dashboard.index')
            ->with('success', __('onboarding.messages.completed', ['company' => $company->name]));
    }

}
