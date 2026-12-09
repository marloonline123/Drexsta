<?php

namespace Tests\Unit;

use App\Helpers\PermissionCategory;
use App\Helpers\PermissionHelper;
use Tests\TestCase;

class PermissionHelperTest extends TestCase
{
    public function test_returns_all_configured_permissions_and_categories(): void
    {
        $all = PermissionHelper::all();
        $categories = PermissionHelper::categories();

        $this->assertContains('users.view', $all);
        $this->assertContains('employees.assign-roles', $all);
        $this->assertContains('payment-methods.delete', $all);
        $this->assertSame($all, permissions()->all());
        $this->assertContains('job-titles', $categories);
    }

    public function test_resolves_categories_and_permissions_with_multiple_naming_styles(): void
    {
        $this->assertInstanceOf(PermissionCategory::class, PermissionHelper::get('users'));
        $this->assertInstanceOf(PermissionCategory::class, PermissionHelper::users());
        $this->assertInstanceOf(PermissionCategory::class, permissions('job-titles'));

        $this->assertSame('users.view', permissions()->users->view);
        $this->assertSame('users.view', permissions('users')->view);
        $this->assertSame('users.view', permissions('users.view'));
        $this->assertSame('users.view', PermissionHelper::get('users.view'));

        // camelCase & snake_case normalization
        $this->assertSame('job-titles.create', permissions()->jobTitles->create);
        $this->assertSame('job-titles.create', permissions()->job_titles->create);
        $this->assertSame('employees.assign-roles', permissions()->employees->assignRoles);
        $this->assertSame('employees.assign-roles', permissions('employees')->assign_roles);

        // Category all()
        $this->assertSame(
            ['users.view', 'users.create', 'users.edit', 'users.delete'],
            permissions('users')->all()
        );
    }

    public function test_checks_existence_and_returns_null_for_invalid_inputs(): void
    {
        $this->assertTrue(PermissionHelper::exists('users.view'));
        $this->assertFalse(PermissionHelper::exists('users.unknown'));
        $this->assertNull(PermissionHelper::get('unknown-category'));
        $this->assertNull(PermissionHelper::get('users.unknown'));
        $this->assertNull(permissions()->users->unknown);
        $this->assertNull(permissions()->unknownCategory);
    }
}
