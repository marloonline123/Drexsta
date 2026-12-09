import React from 'react'
import EmployeeItem from './employee-item'
import { Employee } from '@/types'

export default function EmployeesList({ employees }: { employees: Employee[] }) {
    return (
        <div className="grid gap-4">
            {employees.map((employee, index) => (
                <EmployeeItem key={employee.username} employee={employee} index={index} />
            ))}
        </div>
    )
}
