<?php

use App\Http\Controllers\Dashboard\CompanyOnboardingController;
use Illuminate\Support\Facades\Route;

// Multi-step Company Onboarding Wizard (Navbar-only, does not require hasActiveCompany)
Route::middleware(['auth', 'verified', 'onboardingComplete'])
    ->prefix('companies/onboarding')
    ->name('companies.onboarding.')
    ->group(function () {
        Route::get('pending', [CompanyOnboardingController::class, 'pending'])->name('pending');
        Route::post('company/{company?}', [CompanyOnboardingController::class, 'saveCompany'])->name('save-company');
        Route::put('{company}/roles', [CompanyOnboardingController::class, 'saveRoles'])->name('save-roles');
        Route::put('{company}/departments', [CompanyOnboardingController::class, 'saveDepartments'])->name('save-departments');
        Route::put('{company}/employment-types', [CompanyOnboardingController::class, 'saveEmploymentTypes'])->name('save-employment-types');
        Route::put('{company}/job-titles', [CompanyOnboardingController::class, 'saveJobTitles'])->name('save-job-titles');
        Route::put('{company}/abilities', [CompanyOnboardingController::class, 'saveAbilities'])->name('save-abilities');
        Route::put('{company}/approval-policies', [CompanyOnboardingController::class, 'saveApprovalPolicies'])->name('save-approval-policies');
        Route::post('{company}/complete', [CompanyOnboardingController::class, 'complete'])->name('complete');
        Route::get('{company?}', [CompanyOnboardingController::class, 'show'])->name('show');
    });
