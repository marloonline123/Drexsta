<?php

namespace Database\Seeders;

use Illuminate\Database\Console\Seeds\WithoutModelEvents;
use Illuminate\Database\Seeder;

class LocalTesterSeeder extends Seeder
{
    /**
     * Run the database seeds.
     */
    public function run(): void
    {
        // 1. Create Core Data (Companies and Users)
        $this->call([
            CompanyAndUserSeeder::class ,
        ]);

        // 2. Setup Abilities and Approval Policies for the created companies
        $this->call([
            ApprovalPolicySeeder::class
        ]);

        // 3. Setup Permissions and Roles for the created companies
        $this->call([
            PermissionSeeder::class ,
        ]);

        // 3. Setup Organization Structure (Departments, Job Titles, assigning users)
        $this->call([
            OrganizationSeeder::class ,
        ]);

        // 4. Setup HR Information (Contracts, Employment Types, Compensation)
        $this->call([
            HrSeeder::class ,
        ]);

        // 5. Setup Payroll & Financials (Banks, Payment Methods, Payrolls)
        $this->call([
            PayrollSeeder::class ,
        ]);

        // 6. Setup Operations Data (Attendance, Leaves, Performance Reviews)
        $this->call([
            OperationsSeeder::class ,
        ]);

        // 7. Assign Roles to Users
        $this->call([
            AssignUserRoleSeeder::class
        ]);
    }
}
