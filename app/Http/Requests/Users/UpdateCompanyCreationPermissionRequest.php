<?php

namespace App\Http\Requests\Users;

use Illuminate\Contracts\Validation\ValidationRule;
use Illuminate\Foundation\Http\FormRequest;
use Illuminate\Validation\Rule;

class UpdateCompanyCreationPermissionRequest extends FormRequest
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
            'can_create_company' => ['required', 'boolean'],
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
