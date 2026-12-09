<?php

namespace App\Http\Requests\Onboarding;

use Illuminate\Contracts\Validation\ValidationRule;
use Illuminate\Foundation\Http\FormRequest;

class SaveEmploymentTypesRequest extends FormRequest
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
            'employment_types' => ['required', 'array', 'min:1'],
            'employment_types.*.id' => ['nullable', 'integer'],
            'employment_types.*.name' => ['required', 'string', 'max:120'],
            'employment_types.*.description' => ['nullable', 'string', 'max:500'],
        ];
    }
}
