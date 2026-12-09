<?php

namespace App\Models;

use App\Enums\CompanyUserRole;
use App\Traits\GlobalScopes\HasSearchScope;
use Illuminate\Contracts\Auth\MustVerifyEmail;
use Illuminate\Database\Eloquent\Factories\HasFactory;
use Illuminate\Database\Eloquent\Relations\BelongsTo;
use Illuminate\Database\Eloquent\Relations\BelongsToMany;
use Illuminate\Database\Eloquent\SoftDeletes;
use Illuminate\Foundation\Auth\User as Authenticatable;
use Illuminate\Notifications\Notifiable;
use Illuminate\Support\Collection;
use Spatie\Permission\PermissionRegistrar;
use Spatie\Permission\Traits\HasRoles;

class User extends Authenticatable implements MustVerifyEmail
{
    /** @use HasFactory<\Database\Factories\UserFactory> */
    use HasFactory, Notifiable, SoftDeletes, HasRoles, HasSearchScope;

    /**
     * The attributes that are mass assignable.
     *
     * @var list<string>
     */
    protected $fillable = [
        'name',
        'username',
        'phone',
        'email',
        'password',
        'profile_photo_path',
        'active_company_id',
        'email_verified_at',
        'is_active',
    ];

    /**
     * The attributes that should be hidden for serialization.
     *
     * @var list<string>
     */
    protected $hidden = [
        'password',
        'remember_token',
    ];

    /**
     * Get the attributes that should be cast.
     *
     * @return array<string, string>
     */
    protected function casts(): array
    {
        return [
            'email_verified_at' => 'datetime',
            'password' => 'hashed',
            'is_active' => 'boolean',
        ];
    }

    public function getRouteKeyName(): string
    {
        return 'username';
    }

    public function activeCompany(): BelongsTo
    {
        return $this->belongsTo(Company::class, 'active_company_id');
    }

    public function companies(): BelongsToMany
    {
        return $this->belongsToMany(Company::class, 'company_user')
            ->using(CompanyUser::class)
            ->withPivot(['role', 'is_active', 'joined_at', 'left_at'])
            ->withTimestamps();
    }

    public function managedCompanies(): BelongsToMany
    {
        return $this->companies()->where('company_user.role', CompanyUserRole::MANAGER->value);
    }

    public function ownedCompanies(): BelongsToMany
    {
        return $this->managedCompanies();
    }

    public function abilities(): BelongsToMany
    {
        return $this->belongsToMany(Ability::class, 'ability_assignments')->withPivot('company_id');
    }

    public function jobTitles(): BelongsToMany
    {
        return $this->belongsToMany(JobTitle::class, 'job_title_user', 'employee_id', 'job_title_id')->withPivot('company_id');
    }

    public function departments(): BelongsToMany
    {
        return $this->belongsToMany(Department::class, 'department_employee', 'employee_id', 'department_id')->withPivot('company_id', 'role');
    }

    /**
     * Resolve combined permissions from both the active company team scope and global (system) roles.
     */
    public function getSystemAndCompanyPermissions(): Collection
    {
        $registrar = app(PermissionRegistrar::class);
        $originalTeamId = $registrar->getPermissionsTeamId();

        $permissions = collect($this->getAllPermissions());

        if ($originalTeamId !== null) {
            $registrar->setPermissionsTeamId(null);
            $clone = clone $this;
            $clone->unsetRelation('roles')->unsetRelation('permissions');
            $permissions = $permissions->merge($clone->getAllPermissions())->unique('id')->values();
            $registrar->setPermissionsTeamId($originalTeamId);
        }

        return $permissions;
    }

    public function hasSystemOrCompanyPermission(string $permission): bool
    {
        return $this->getSystemAndCompanyPermissions()->contains('name', $permission);
    }
}
