<?php

namespace App\Http\Requests\Users;

use Illuminate\Contracts\Validation\ValidationRule;
use Illuminate\Foundation\Http\FormRequest;
use Illuminate\Validation\Rule;

class StoreUserRequest extends FormRequest
{
    public function authorize(): bool
    {
        return (bool) $this->user()?->isSystemAdmin();
    }

    /**
     * @return array<string, ValidationRule|array<mixed>|string>
     */
    public function rules(): array
    {
        return [
            'name' => ['required', 'string', 'max:255'],
            'email' => ['required', 'email', 'max:255', 'unique:users,email'],
            'username' => ['nullable', 'string', 'max:100', 'unique:users,username'],
            'phone' => ['nullable', 'string', 'max:25', 'unique:users,phone'],
            'password' => ['required', 'string', 'min:8', 'max:100'],
            'can_create_company' => ['sometimes', 'boolean'],
            'quota_mode' => ['nullable', Rule::in(['unlimited', 'limited'])],
            'company_creation_limit' => [
                'nullable',
                'integer',
                'min:1',
                'max:1000',
                Rule::requiredIf(fn () => $this->boolean('can_create_company') && $this->input('quota_mode') === 'limited'),
            ],
        ];
    }
}
