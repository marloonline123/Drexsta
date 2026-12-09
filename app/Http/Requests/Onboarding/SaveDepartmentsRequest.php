<?php

namespace App\Http\Requests\Onboarding;

use Illuminate\Contracts\Validation\ValidationRule;
use Illuminate\Foundation\Http\FormRequest;

class SaveDepartmentsRequest extends FormRequest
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
            'departments' => ['required', 'array', 'min:1'],
            'departments.*.id' => ['nullable', 'integer'],
            'departments.*.name' => ['required', 'string', 'max:150'],
            'departments.*.description' => ['nullable', 'string', 'max:500'],
            'departments.*.annual_budget' => ['nullable', 'numeric', 'min:0'],
        ];
    }
}
