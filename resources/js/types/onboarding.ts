import { Company } from './companies';

export interface OnboardingIndustryPreset {
    key: string;
    name: string;
    templates: string[];
}

export interface OnboardingRolePreset {
    name: string;
    badge?: string;
    is_executive?: boolean;
    description: string;
    permissions: string[];
}

export interface OnboardingDepartmentPreset {
    name: string;
    description: string;
    annual_budget: number;
    essential: boolean;
}

export interface OnboardingEmploymentTypePreset {
    name: string;
    description: string;
    recommended: boolean;
}

export interface OnboardingJobTitlePreset {
    title: string;
    department: string;
    industries?: string[];
    description: string;
    recommended: boolean;
    is_executive?: boolean;
}

export interface OnboardingPresets {
    email_prefixes: string[];
    address_suggestions: string[];
    industries: OnboardingIndustryPreset[];
    default_roles: OnboardingRolePreset[];
    departments: {
        universal: OnboardingDepartmentPreset[];
        by_industry: Record<string, OnboardingDepartmentPreset[]>;
    };
    employment_types: OnboardingEmploymentTypePreset[];
    job_titles: OnboardingJobTitlePreset[];
}

export interface OnboardingRoleItem {
    id?: number | null;
    name: string;
    permissions: string[];
}

export interface OnboardingDepartmentItem {
    id?: number | null;
    name: string;
    description: string;
    annual_budget: number;
}

export interface OnboardingEmploymentTypeItem {
    id?: number | null;
    name: string;
    description: string;
}

export interface OnboardingJobTitleItem {
    id?: number | null;
    title: string;
    description: string;
}

export interface OnboardingAbilityItem {
    id?: number | null;
    key: string;
    label: string;
    description: string;
}

export interface OnboardingApprovalPolicyItem {
    id?: number | null;
    action: string;
    steps: string[];
}

export interface OnboardingExistingUser {
    id: number;
    name: string;
    username: string;
    email: string;
    phone?: string | null;
}

export interface IncompleteCompanyDraft {
    id: number;
    name: string;
    slug: string;
    industry: string;
    onboarding_step: number;
    updated_at: string;
}

export interface CompanyOnboardingPageProps {
    company: Company | null;
    currentStep: number;
    maxUnlockedStep: number;
    isInitialSystemOnboarding: boolean;
    incompleteDrafts: IncompleteCompanyDraft[];
    savedRoles: OnboardingRoleItem[];
    savedDepartments: OnboardingDepartmentItem[];
    savedEmploymentTypes: OnboardingEmploymentTypeItem[];
    savedJobTitles: OnboardingJobTitleItem[];
    savedAbilities: OnboardingAbilityItem[];
    savedApprovalPolicies: OnboardingApprovalPolicyItem[];
    presets: OnboardingPresets;
    permissionGroups: Record<string, string[]>;
    existingUsers: OnboardingExistingUser[];
}
