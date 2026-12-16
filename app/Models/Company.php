<?php

namespace App\Models;

use App\Enums\CompanyUserRole;
use App\Traits\GlobalScopes\HasActiveScope;
use App\Traits\GlobalScopes\HasFilterByScope;
use App\Traits\GlobalScopes\HasSearchScope;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;
use Illuminate\Database\Eloquent\Relations\BelongsToMany;
use Illuminate\Database\Eloquent\Relations\HasMany;
use Illuminate\Database\Eloquent\SoftDeletes;

class Company extends Model
{
    use SoftDeletes, HasSearchScope, HasFilterByScope, HasActiveScope;

    protected $fillable = [
        'name',
        'industry',
        'slug',
        'phone',
        'email',
        'address',
        'description',
        'logo_path',
        'is_active',
        'onboarding_step',
        'onboarding_completed_at',
        'created_by',
    ];

    protected function casts(): array
    {
        return [
            'is_active' => 'boolean',
            'onboarding_step' => 'integer',
            'onboarding_completed_at' => 'datetime',
        ];
    }

    public function getRouteKeyName(): string
    {
        return 'slug';
    }

    public function isOnboardingComplete(): bool
    {
        return $this->onboarding_completed_at !== null;
    }

    public function creator(): BelongsTo
    {
        return $this->belongsTo(User::class, 'created_by');
    }

    public function users(): BelongsToMany
    {
        return $this->belongsToMany(User::class, 'company_user')
            ->using(CompanyUser::class)
            ->withPivot(['role', 'is_active', 'joined_at', 'left_at'])
            ->withTimestamps();
    }

    public function managers(): BelongsToMany
    {
        return $this->users()->where('company_user.role', CompanyUserRole::MANAGER->value);
    }

    public function owner(): ?User
    {
        return $this->managers()->first();
    }

    public function ceo(): ?User
    {
        $ceoRole = $this->roles()->where('name', 'CEO')->first();
        if ($ceoRole) {
            $ceoUser = User::query()
                ->whereExists(function ($sub) use ($ceoRole) {
                    $sub->selectRaw('1')
                        ->from('model_has_roles')
                        ->whereColumn('model_has_roles.model_id', 'users.id')
                        ->where('model_has_roles.model_type', User::class)
                        ->where('model_has_roles.role_id', $ceoRole->id)
                        ->where('model_has_roles.company_id', $this->id);
                })
                ->first();

            if ($ceoUser) {
                return $ceoUser;
            }
        }

        return $this->owner();
    }

    public function employees(): BelongsToMany
    {
        return $this->users()->where('company_user.role', CompanyUserRole::EMPLOYEE->value);
    }

    public function departments(): HasMany
    {
        return $this->hasMany(Department::class);
    }

    public function employmentTypes(): HasMany
    {
        return $this->hasMany(EmploymentType::class);
    }

    public function jobTitles(): HasMany
    {
        return $this->hasMany(JobTitle::class);
    }

    public function roles(): HasMany
    {
        return $this->hasMany(Role::class);
    }

    public function permissions(): HasMany
    {
        return $this->hasMany(Permission::class);
    }

    public function abilities(): HasMany
    {
        return $this->hasMany(Ability::class);
    }

    public function approvalPolicies(): HasMany
    {
        return $this->hasMany(ApprovalPolicy::class);
    }

    public function jobRequisitions(): HasMany
    {
        return $this->hasMany(JobRequisition::class);
    }

    public function jobPostings(): HasMany
    {
        return $this->hasMany(JobPosting::class);
    }
}
