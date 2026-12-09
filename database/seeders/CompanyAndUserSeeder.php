<?php

namespace Database\Seeders;

use App\Enums\CompanyUserRole;
use App\Models\Company;
use App\Models\Role;
use App\Models\User;
use Illuminate\Database\Seeder;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Str;
use Spatie\Permission\PermissionRegistrar;

class CompanyAndUserSeeder extends Seeder
{
    public function run(): void
    {
        $company1 = Company::create([
            'name' => 'TechNova Solutions',
            'industry' => 'Technology & SaaS',
            'slug' => Str::slug('TechNova Solutions'),
            'phone' => '+1-555-0198',
            'email' => 'contact@technova.com',
            'address' => '120 Innovation Drive, Silicon Valley, CA',
            'description' => 'A leading software development agency specializing in SaaS solutions.',
            'is_active' => true,
            'onboarding_step' => 6,
            'onboarding_completed_at' => now(),
        ]);

        $company2 = Company::create([
            'name' => 'Apex Financial Services',
            'industry' => 'Finance & Banking',
            'slug' => Str::slug('Apex Financial'),
            'phone' => '+1-555-0245',
            'email' => 'hello@apexfinancial.com',
            'address' => '400 Wall Street, Suite 500, New York, NY',
            'description' => 'Providing comprehensive financial planning and corporate accounting.',
            'is_active' => true,
            'onboarding_step' => 6,
            'onboarding_completed_at' => now(),
        ]);

        $company3 = Company::create([
            'name' => 'GreenLeaf Retail',
            'industry' => 'Retail & E-Commerce',
            'slug' => Str::slug('GreenLeaf Retail'),
            'phone' => '+1-555-0872',
            'email' => 'support@greenleaf.shop',
            'address' => '800 Commerce Blvd, Austin, TX',
            'description' => 'Fast-growing retail chain offering sustainable everyday products.',
            'is_active' => true,
            'onboarding_step' => 6,
            'onboarding_completed_at' => now(),
        ]);

        $password = Hash::make('password123');

        $ceos = [
            ['name' => 'Sarah Connor', 'username' => 'sconnor', 'email' => 'sarah@technova.com', 'company' => $company1],
            ['name' => 'Michael Chen', 'username' => 'mchen', 'email' => 'michael@apexfinancial.com', 'company' => $company2],
            ['name' => 'Elena Rodriguez', 'username' => 'erodriguez', 'email' => 'elena@greenleaf.shop', 'company' => $company3],
        ];

        foreach ($ceos as $index => $ceoData) {
            $user = User::create([
                'name' => $ceoData['name'],
                'username' => $ceoData['username'],
                'email' => $ceoData['email'],
                'password' => $password,
                'active_company_id' => $ceoData['company']->id,
                'phone' => '555-000' . ($index + 1),
                'email_verified_at' => now(),
            ]);

            $ceoData['company']->users()->attach($user->id, [
                'role' => CompanyUserRole::MANAGER->value,
                'is_active' => true,
                'joined_at' => now(),
            ]);
        }

        $techEmployees = [
            ['name' => 'David Smith', 'username' => 'dsmith', 'email' => 'david@technova.com'],
            ['name' => 'Jessica Taylor', 'username' => 'jtaylor', 'email' => 'jessica@technova.com'],
        ];

        foreach ($techEmployees as $idx => $empData) {
            $user = User::create([
                'name' => $empData['name'],
                'username' => $empData['username'],
                'email' => $empData['email'],
                'password' => $password,
                'active_company_id' => $company1->id,
                'phone' => '555-100' . ($idx + 1),
                'email_verified_at' => now(),
            ]);

            $company1->users()->attach($user->id, [
                'role' => CompanyUserRole::EMPLOYEE->value,
                'is_active' => true,
                'joined_at' => now(),
            ]);
        }

        $adminUser = User::create([
            'name' => 'System Admin',
            'username' => 'admin',
            'email' => 'admin@admin.net',
            'password' => Hash::make('12345678'),
            'active_company_id' => $company1->id,
            'phone' => '1234567890',
            'email_verified_at' => now(),
        ]);

        foreach ([$company1, $company2, $company3] as $company) {
            $company->update(['created_by' => $adminUser->id]);
            $company->users()->attach($adminUser->id, [
                'role' => CompanyUserRole::MANAGER->value,
                'is_active' => true,
                'joined_at' => now(),
            ]);
        }

        app(PermissionRegistrar::class)->setPermissionsTeamId(null);
        Role::firstOrCreate(['name' => 'super-admin', 'guard_name' => 'web', 'company_id' => null]);
        $adminUser->assignRole('super-admin');

        Log::info('Company and User seeding completed successfully.');
    }
}
