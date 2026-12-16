<?php

namespace Database\Seeders;

use App\Models\Role;
use App\Models\User;
use Illuminate\Database\Seeder;
use Illuminate\Support\Facades\Hash;
use Spatie\Permission\PermissionRegistrar;

class ProductionSeeder extends Seeder
{
    /**
     * Run the database seeds.
     */
    public function run(): void
    {
        // 1. Setup System Permissions
        $this->call([
            SystemPermissionSeeder::class,
        ]);

        app(PermissionRegistrar::class)->setPermissionsTeamId(null);

        $systemAdminRole = Role::firstOrCreate([
            'name' => 'System Admin',
            'guard_name' => 'web',
            'company_id' => null,
        ]);

        $systemAdminRole->syncPermissions([
            system_permissions('companies')->create,
            system_permissions('companies')->view,
            system_permissions('companies')->edit,
            system_permissions('companies')->assign_ceo,
        ]);

        $user = User::firstOrCreate(
            ['email' => env('SYSTEM_ADMIN_EMAIL', 'admin@admin.net')],
            [
                'name' => 'System Admin',
                'username' => 'system.admin',
                'password' => Hash::make((string) env('SYSTEM_ADMIN_PASSWORD', 'ChangeMeImmediately!2026')),
                'email_verified_at' => now(),
                'is_active' => true,
            ]
        );

        $user->assignRole($systemAdminRole);
    }
}
