<?php

namespace App\Http\Requests\Onboarding;

use App\Models\User;
use Illuminate\Contracts\Validation\ValidationRule;
use Illuminate\Foundation\Http\FormRequest;
use Illuminate\Validation\Rule;

class CompleteOnboardingRequest extends FormRequest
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
        $mode = $this->input('mode', 'existing');

        $rules = [
            'mode' => ['required', Rule::in(['existing', 'create'])],
            'department_id' => ['nullable', 'integer'],
            'job_title_id' => ['nullable', 'integer'],
        ];

        if ($mode === 'create') {
            $rules['name'] = ['required', 'string', 'max:255'];
            $rules['email'] = ['required', 'email', 'max:255', 'unique:users,email'];
            $rules['username'] = ['nullable', 'string', 'max:100', 'unique:users,username'];
            $rules['phone'] = ['nullable', 'string', 'max:25', 'unique:users,phone'];
            $rules['password'] = ['required', 'string', 'min:8', 'max:100'];
        } else {
            $rules['user_id'] = [
                'required',
                'integer',
                'exists:users,id',
                function (string $attribute, mixed $value, \Closure $fail) {
                    if (User::find($value)?->isSystemAdmin()) {
                        $fail('A System Admin cannot be assigned as a company CEO.');
                    }
                },
            ];
        }

        return $rules;
    }
}
