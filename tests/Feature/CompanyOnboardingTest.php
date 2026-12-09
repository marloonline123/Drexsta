<?php

namespace Tests\Feature;

use App\Enums\CompanyUserRole;
use App\Models\Company;
use App\Models\Role;
use App\Models\User;
use Database\Seeders\SystemPermissionSeeder;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Spatie\Permission\PermissionRegistrar;
use Tests\TestCase;

class CompanyOnboardingTest extends TestCase
{
    use RefreshDatabase;

    protected function createSystemAdmin(): User
    {
        $this->seed(SystemPermissionSeeder::class);

        app(PermissionRegistrar::class)->setPermissionsTeamId(null);

        $role = Role::firstOrCreate([
            'name' => 'System Admin',
            'guard_name' => 'web',
            'company_id' => null,
        ]);

        $role->syncPermissions(['companies.create', 'companies.view', 'companies.edit']);

        $admin = User::factory()->create([
            'username' => 'sys.admin',
            'email_verified_at' => now(),
            'active_company_id' => null,
        ]);

        $admin->assignRole($role);

        return $admin;
    }

    public function test_middleware_redirects_privileged_user_to_onboarding_when_no_company_exists(): void
    {
        $admin = $this->createSystemAdmin();

        $response = $this->actingAs($admin)->get('/dashboard');

        $response->assertRedirect(route('companies.onboarding.show'));
    }

    public function test_middleware_redirects_non_privileged_user_to_pending_page_when_creator_exists(): void
    {
        $this->createSystemAdmin();

        $regularUser = User::factory()->create([
            'username' => 'regular.user',
            'email_verified_at' => now(),
            'active_company_id' => null,
        ]);

        $response = $this->actingAs($regularUser)->get('/dashboard');

        $response->assertRedirect(route('companies.onboarding.pending'));
    }

    public function test_full_six_step_onboarding_persists_progress_and_assigns_ceo_and_manager_pivot(): void
    {
        $admin = $this->createSystemAdmin();

        // Step 1: Create company -> auto-provisions default roles and advances to step 2
        $step1 = $this->actingAs($admin)->post(route('companies.onboarding.save-company'), [
            'name' => 'Nova Dynamics',
            'industry' => 'Technology & SaaS',
            'email' => 'contact@novadynamics.com',
            'description' => 'Enterprise cloud platform.',
        ]);

        $company = Company::withoutGlobalScopes()->where('name', 'Nova Dynamics')->firstOrFail();
        $step1->assertRedirect(route('companies.onboarding.show', ['company' => $company->slug, 'step' => 2]));
        $this->assertSame(2, $company->onboarding_step);
        $this->assertNull($company->onboarding_completed_at);
        $this->assertTrue(Role::where('company_id', $company->id)->where('name', 'CEO')->exists());

        // Closing and reopening /dashboard or /dashboard/companies/edit redirects back to saved draft
        $this->actingAs($admin)->get('/dashboard')->assertRedirect(route('companies.onboarding.show'));
        $this->actingAs($admin)
            ->get(route('companies.onboarding.show'))
            ->assertRedirect(route('companies.onboarding.show', ['company' => $company->slug]));

        // Step 2: Save roles
        $this->actingAs($admin)->put(route('companies.onboarding.save-roles', $company), [
            'roles' => [
                ['name' => 'CEO', 'permissions' => ['companies.view', 'companies.edit', 'employees.view']],
                ['name' => 'Employee', 'permissions' => ['employees.view']],
            ],
        ])->assertRedirect(route('companies.onboarding.show', ['company' => $company->slug, 'step' => 3]));

        $this->assertSame(3, $company->fresh()->onboarding_step);

        // Step 3: Save departments
        $this->actingAs($admin)->put(route('companies.onboarding.save-departments', $company), [
            'departments' => [
                ['name' => 'Executive & Leadership', 'description' => 'Leadership', 'annual_budget' => 200000],
                ['name' => 'Software Engineering', 'description' => 'Product R&D', 'annual_budget' => 300000],
            ],
        ])->assertRedirect(route('companies.onboarding.show', ['company' => $company->slug, 'step' => 4]));

        $this->assertSame(4, $company->fresh()->onboarding_step);

        // Step 4: Save employment types
        $this->actingAs($admin)->put(route('companies.onboarding.save-employment-types', $company), [
            'employment_types' => [
                ['name' => 'Full-Time', 'description' => 'Permanent'],
            ],
        ])->assertRedirect(route('companies.onboarding.show', ['company' => $company->slug, 'step' => 5]));

        // Step 5: Save job titles
        $this->actingAs($admin)->put(route('companies.onboarding.save-job-titles', $company), [
            'job_titles' => [
                ['title' => 'Chief Executive Officer (CEO)', 'description' => 'Company CEO'],
            ],
        ])->assertRedirect(route('companies.onboarding.show', ['company' => $company->slug, 'step' => 6]));

        // Step 6: Save abilities
        $this->actingAs($admin)->put(route('companies.onboarding.save-abilities', $company), [
            'abilities' => [
                ['key' => 'department_head', 'label' => 'Department Head', 'description' => 'Department approvals'],
                ['key' => 'ceo', 'label' => 'CEO', 'description' => 'Executive approvals'],
            ],
        ])->assertRedirect(route('companies.onboarding.show', ['company' => $company->slug, 'step' => 7]));

        $this->assertSame(7, $company->fresh()->onboarding_step);

        // Step 7: Save approval policies
        $this->actingAs($admin)->put(route('companies.onboarding.save-approval-policies', $company), [
            'policies' => [
                ['action' => 'leave_approval', 'steps' => ['department_head']],
                ['action' => 'contract_approval', 'steps' => ['department_head', 'ceo']],
            ],
        ])->assertRedirect(route('companies.onboarding.show', ['company' => $company->slug, 'step' => 8]));

        $this->assertSame(8, $company->fresh()->onboarding_step);

        // Step 8: Create new user as CEO / Owner
        $this->actingAs($admin)->post(route('companies.onboarding.complete', $company), [
            'mode' => 'create',
            'name' => 'Alex Mercer',
            'email' => 'alex@novadynamics.com',
            'password' => 'SecurePass!2026',
        ])->assertRedirect(route('dashboard.index'));

        $company->refresh();
        $this->assertNotNull($company->onboarding_completed_at);

        $newCeo = User::where('email', 'alex@novadynamics.com')->firstOrFail();
        $pivot = $company->users()->where('users.id', $newCeo->id)->first()?->pivot;
        $this->assertNotNull($pivot);
        $this->assertSame(CompanyUserRole::MANAGER, $pivot->role);
        $this->assertTrue($pivot->is_active);
        $this->assertNotNull($pivot->joined_at);

        app(PermissionRegistrar::class)->setPermissionsTeamId($company->id);
        $this->assertTrue($newCeo->fresh()->hasRole('CEO'));
    }

    public function test_editing_incomplete_company_redirects_to_onboarding_wizard(): void
    {
        $admin = $this->createSystemAdmin();

        // Completed company so dashboard routes are accessible
        $completed = Company::create([
            'name' => 'Completed Corp',
            'industry' => 'Finance & Banking',
            'slug' => 'completed-corp',
            'is_active' => true,
            'onboarding_step' => 6,
            'onboarding_completed_at' => now(),
            'created_by' => $admin->id,
        ]);
        $completed->users()->attach($admin->id, ['role' => CompanyUserRole::MANAGER->value, 'is_active' => true, 'joined_at' => now()]);
        $admin->update(['active_company_id' => $completed->id]);

        // Incomplete draft company stopped at step 4
        $draft = Company::create([
            'name' => 'Halfway Inc',
            'industry' => 'Technology & SaaS',
            'slug' => 'halfway-inc',
            'is_active' => true,
            'onboarding_step' => 4,
            'onboarding_completed_at' => null,
            'created_by' => $admin->id,
        ]);

        $this->actingAs($admin)
            ->get(route('dashboard.companies.edit', $draft))
            ->assertRedirect(route('companies.onboarding.show', $draft));
    }
}
