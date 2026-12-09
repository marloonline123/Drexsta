<?php

namespace App\Enums;

enum CompanyUserRole: string
{
    case MANAGER = 'manager';
    case EMPLOYEE = 'employee';

    /**
     * @return array<int, string>
     */
    public static function values(): array
    {
        return array_column(self::cases(), 'value');
    }

    /**
     * @return array<string, string>
     */
    public static function labels(): array
    {
        return [
            self::MANAGER->value => 'Manager',
            self::EMPLOYEE->value => 'Employee',
        ];
    }
}
