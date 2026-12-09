<?php

namespace App\Models;

use App\Enums\CompanyUserRole;
use Illuminate\Database\Eloquent\Relations\Pivot;
use Illuminate\Support\Facades\Auth;

class CompanyUser extends Pivot
{
    protected $table = 'company_user';

    public $incrementing = true;

    protected $fillable = [
        'company_id',
        'user_id',
        'role',
        'is_active',
        'joined_at',
        'left_at',
    ];

    protected function casts(): array
    {
        return [
            'role' => CompanyUserRole::class,
            'is_active' => 'boolean',
            'joined_at' => 'datetime',
            'left_at' => 'datetime',
        ];
    }

    protected static function booted(): void
    {
        static::creating(function (self $model) {
            if (Auth::check()) {
                $model->company_id = $model->company_id ?? Auth::user()->active_company_id;
            }

            $model->role = $model->role ?? CompanyUserRole::EMPLOYEE;
            $model->is_active = $model->is_active ?? true;
            $model->joined_at = $model->joined_at ?? now();
            $model->updated_at = $model->updated_at ?? now();
            $model->created_at = $model->created_at ?? now();
        });
    }
}
