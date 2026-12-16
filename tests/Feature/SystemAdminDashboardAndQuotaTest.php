<?php

namespace Tests\Feature;

use App\Models\Company;
use App\Models\Role;
use App\Models\User;
use Database\Seeders\SystemPermissionSeeder;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Spatie\Permission\PermissionRegistrar;
use Tests\TestCase;

class SystemAdminDashboardAndQuotaTest extends TestCase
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

        $role->syncPermissions([
            'companies.create',
            'companies.view',
            'companies.edit',
            'users.view',
            'users.create',
            'users.edit',
        ]);

        $admin = User::factory()->create([
            'username' => 'sys.admin',
            'email_verified_at' => now(),
            'active_company_id' => null,
        ]);

        $admin->assignRole($role);

        return $admin;
    }

    public function test_system_admin_can_access_dashboard_and_users_without_active_company(): void
    {
        $admin = $this->createSystemAdmin();

        // Seed one completed company so onboarding middleware lets dashboard through
        Company::create([
            'name' => 'Existing Co',
            'slug' => 'existing-co',
            'industry' => 'Technology & SaaS',
            'created_by' => $admin->id,
            'is_active' => true,
            'onboarding_step' => 8,
            'onboarding_completed_at' => now(),
        ]);

        $this->actingAs($admin)
            ->get(route('dashboard.index'))
            ->assertOk()
            ->assertInertia(fn ($page) => $page
                ->component('dashboard/dashboard')
                ->where('isSystemAdmin', true)
                ->has('systemAdminStats')
            );

        $this->actingAs($admin)
            ->get(route('dashboard.users.index'))
            ->assertOk()
            ->assertInertia(fn ($page) => $page->component('dashboard/users/index'));
    }

    public function test_system_admin_can_register_user_with_limited_company_creation_quota_that_auto_revokes(): void
    {
        $admin = $this->createSystemAdmin();

        Company::create([
            'name' => 'Existing Co',
            'slug' => 'existing-co',
            'industry' => 'Technology & SaaS',
            'created_by' => $admin->id,
            'is_active' => true,
            'onboarding_step' => 8,
            'onboarding_completed_at' => now(),
        ]);

        // System Admin registers a new user with quota of 1 company
        $this->actingAs($admin)
            ->post(route('dashboard.users.store'), [
                'name' => 'Quota Creator',
                'email' => 'creator@example.com',
                'password' => 'Password123!',
                'can_create_company' => true,
                'quota_mode' => 'limited',
                'company_creation_limit' => 1,
            ])
            ->assertRedirect();

        $creator = User::where('email', 'creator@example.com')->firstOrFail();
        $this->assertTrue($creator->hasSystemOrCompanyPermission('companies.create'));
        $this->assertSame(1, $creator->company_creation_remaining);

        // Creator can create 1 company via onboarding Step 1
        $this->actingAs($creator)
            ->post(route('companies.onboarding.save-company'), [
                'name' => 'First Allowed Co',
                'industry' => 'Technology & SaaS',
            ])
            ->assertRedirect();

        $creator->refresh();
        $this->assertSame(0, $creator->company_creation_remaining);
        $this->assertFalse($creator->hasSystemOrCompanyPermission('companies.create'));

        // Creator cannot create a second company
        $this->actingAs($creator)
            ->post(route('companies.onboarding.save-company'), [
                'name' => 'Second Disallowed Co',
                'industry' => 'Technology & SaaS',
            ])
            ->assertForbidden();

        // System Admin can re-grant unlimited or another count
        $this->actingAs($admin)
            ->patch(route('dashboard.users.update-company-permission', $creator), [
                'can_create_company' => true,
                'quota_mode' => 'limited',
                'company_creation_limit' => 2,
            ])
            ->assertRedirect();

        $creator->refresh();
        $this->assertTrue($creator->hasSystemOrCompanyPermission('companies.create'));
        $this->assertSame(2, $creator->company_creation_remaining);
    }

    public function test_system_admin_cannot_be_assigned_as_company_ceo_and_company_has_only_one_ceo(): void
    {
        $admin = $this->createSystemAdmin();
        $firstCeo = User::factory()->create(['username' => 'first.ceo', 'email_verified_at' => now()]);
        $secondCeo = User::factory()->create(['username' => 'second.ceo', 'email_verified_at' => now()]);

        $company = Company::create([
            'name' => 'Single CEO Co',
            'slug' => 'single-ceo-co',
            'industry' => 'Technology & SaaS',
            'created_by' => $admin->id,
            'is_active' => true,
            'onboarding_step' => 8,
            'onboarding_completed_at' => now(),
        ]);

        // Assigning System Admin as CEO must fail validation
        $this->actingAs($admin)
            ->post(route('dashboard.companies.assign-ceo', $company), [
                'mode' => 'existing',
                'user_id' => $admin->id,
            ])
            ->assertSessionHasErrors('user_id');

        // Assign first CEO
        $this->actingAs($admin)
            ->post(route('dashboard.companies.assign-ceo', $company), [
                'mode' => 'existing',
                'user_id' => $firstCeo->id,
            ])
            ->assertRedirect();

        // Assign second CEO -> first CEO loses CEO role for this company
        $this->actingAs($admin)
            ->post(route('dashboard.companies.assign-ceo', $company), [
                'mode' => 'existing',
                'user_id' => $secondCeo->id,
            ])
            ->assertRedirect();

        app(PermissionRegistrar::class)->setPermissionsTeamId($company->id);
        $this->assertFalse($firstCeo->fresh()->hasRole('CEO'));
        $this->assertTrue($secondCeo->fresh()->hasRole('CEO'));
    }
}
