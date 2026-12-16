<?php

namespace App\Http\Requests\Companies;

use App\Models\User;
use Illuminate\Contracts\Validation\ValidationRule;
use Illuminate\Foundation\Http\FormRequest;
use Illuminate\Validation\Rule;

class AssignCompanyCeoRequest extends FormRequest
{
    public function authorize(): bool
    {
        return true;
    }

    /**
     * @return array<string, ValidationRule|array<mixed>|string>
     */
    public function rules(): array
    {
        $mode = $this->input('mode', 'existing');

        $rules = [
            'mode' => ['required', Rule::in(['existing', 'create'])],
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
