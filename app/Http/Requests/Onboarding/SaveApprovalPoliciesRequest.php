<?php

namespace App\Http\Requests\Onboarding;

use Illuminate\Contracts\Validation\ValidationRule;
use Illuminate\Foundation\Http\FormRequest;

class SaveApprovalPoliciesRequest extends FormRequest
{
    /**
     * Determine if the user is authorized to make this request.
     */
    public function authorize(): bool
    {
        return true;
    }

    /**
     * Get the validation rules that apply to the request.
     *
     * @return array<string, ValidationRule|array<mixed>|string>
     */
    public function rules(): array
    {
        return [
            'policies' => ['required', 'array', 'min:1'],
            'policies.*.id' => ['nullable', 'integer'],
            'policies.*.action' => ['required', 'string', 'max:100'],
            'policies.*.steps' => ['required', 'array', 'min:1'],
            'policies.*.steps.*' => ['required', 'string', 'max:100'],
        ];
    }
}
