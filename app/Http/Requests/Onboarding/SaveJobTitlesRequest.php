<?php

namespace App\Http\Requests\Onboarding;

use Illuminate\Contracts\Validation\ValidationRule;
use Illuminate\Foundation\Http\FormRequest;

class SaveJobTitlesRequest extends FormRequest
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
            'job_titles' => ['required', 'array', 'min:1'],
            'job_titles.*.id' => ['nullable', 'integer'],
            'job_titles.*.title' => ['required', 'string', 'max:150'],
            'job_titles.*.description' => ['nullable', 'string', 'max:500'],
        ];
    }
}
