import { type NavItem, type NavItemsData } from '@/types';
import {
    LayoutGrid,
    Building2,
    Users,
    Network,
    Clock,
    Calculator,
    Calendar,
    Briefcase,
    BadgeCheck,
    CheckCheck,
    ShieldAlert,
    Zap,
    CreditCard,
    FileSpreadsheet,
    FileText,
    UserCheck,
    Wallet,
} from 'lucide-react';

// 1. Executive Overview
const executiveNavItems: NavItem[] = [
    {
        title: 'nav.dashboard',
        href: route('dashboard.index'),
        icon: LayoutGrid,
        permission: null,
    },
    {
        title: 'nav.companies',
        href: route('dashboard.companies.index'),
        icon: Building2,
        permission: 'companies.view',
    },
];

// 2. Workforce & Human Capital (HRM)
const workforceNavItems: NavItem[] = [
    {
        title: 'nav.employees',
        href: route('dashboard.employees.index'),
        icon: Users,
        permission: 'employees.view',
    },
    {
        title: 'nav.departments',
        href: route('dashboard.departments.index'),
        icon: Network,
        permission: 'departments.view',
    },
    {
        title: 'nav.jobTitles',
        href: route('dashboard.job-titles.index'),
        icon: BadgeCheck,
        permission: 'job-titles.view',
    },
    {
        title: 'nav.employmentTypes',
        href: route('dashboard.employment-types.index'),
        icon: Briefcase,
        permission: 'employment-types.view',
    },
    {
        title: 'nav.attendance',
        href: '/hrm/attendance',
        icon: Clock,
        permission: 'attendance.view',
    },
    {
        title: 'nav.payroll',
        href: '/hrm/payroll',
        icon: Calculator,
        permission: 'payroll.view',
    },
    {
        title: 'nav.leaves',
        href: '/hrm/leaves',
        icon: Calendar,
        permission: 'leaves.view',
    },
    {
        title: 'nav.banks',
        href: '/hrm/banks',
        icon: CreditCard,
        permission: 'employees.view',
    },
];

// 3. Talent Acquisition
const talentNavItems: NavItem[] = [
    {
        title: 'nav.jobRequisitions',
        href: route('dashboard.job-requisitions.index'),
        icon: FileSpreadsheet,
        permission: 'job-requisitions.view',
    },
    {
        title: 'nav.jobPostings',
        href: route('dashboard.job-postings.index'),
        icon: FileText,
        permission: 'job-postings.view',
    },
    {
        title: 'nav.jobApplications',
        href: route('dashboard.job-applications.index'),
        icon: UserCheck,
        permission: 'job-applications.view',
    },
];

// 4. Governance & Security
const governanceNavItems: NavItem[] = [
    {
        title: 'nav.approvalPolicies',
        href: route('dashboard.approval-policies.index'),
        icon: CheckCheck,
        permission: 'approval-policies.edit',
    },
    {
        title: 'nav.roles',
        href: route('dashboard.roles.index'),
        icon: ShieldAlert,
        permission: 'roles.view',
    },
    {
        title: 'nav.abilities',
        href: route('dashboard.abilities.index'),
        icon: Zap,
        permission: 'abilities.view',
    },
    {
        title: 'nav.paymentMethods',
        href: route('dashboard.payment-methods.index'),
        icon: CreditCard,
        permission: 'payment-methods.view',
    },
];

// 5. Employee Self-Service (ESS)
const selfServiceNavItems: NavItem[] = [
    {
        title: 'nav.myAttendance',
        href: route('dashboard.my-attendance.index'),
        icon: Clock,
        permission: null,
    },
    {
        title: 'nav.myLeaves',
        href: route('dashboard.my-leaves.index'),
        icon: Calendar,
        permission: null,
    },
    {
        title: 'nav.myPayroll',
        href: route('dashboard.my-payroll.index'),
        icon: Calculator,
        permission: null,
    },
    {
        title: 'nav.myLoans',
        href: route('dashboard.my-loans.index'),
        icon: Wallet,
        permission: null,
    },
];

export const NAV_ITEMS_DATA: NavItemsData = [
    {
        categoryName: 'nav.main',
        categoryIcon: LayoutGrid,
        items: executiveNavItems,
    },
    {
        categoryName: 'nav.hrm',
        categoryIcon: Users,
        items: workforceNavItems,
    },
    {
        categoryName: 'nav.talent',
        categoryIcon: Briefcase,
        items: talentNavItems,
    },
    {
        categoryName: 'nav.governance',
        categoryIcon: ShieldAlert,
        items: governanceNavItems,
    },
    {
        categoryName: 'nav.selfService',
        categoryIcon: UserCheck,
        items: selfServiceNavItems,
    },
];

export const SYSTEM_ADMIN_NAV_ITEMS_DATA: NavItemsData = [
    {
        categoryName: 'nav.main',
        categoryIcon: LayoutGrid,
        items: [
            {
                title: 'nav.dashboard',
                href: route('dashboard.index'),
                icon: LayoutGrid,
                permission: null,
            },
            {
                title: 'nav.companies',
                href: route('dashboard.companies.index'),
                icon: Building2,
                permission: 'companies.view',
            },
            {
                title: 'nav.users',
                href: route('dashboard.users.index'),
                icon: Users,
                permission: null,
            },
        ],
    },
];
