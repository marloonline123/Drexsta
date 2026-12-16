import { PaginatedData } from "./global";
import { JobTitle } from "./job-titles";
import { Role } from "./roles";

export type Company = {
    id: number;
    name: string;
    slug: string;
    industry: string;
    email?: string;
    phone?: string;
    address?: string;
    description?: string;
    logo_url?: string;
    is_active: boolean;
    onboarding_step?: number;
    onboarding_completed_at?: string | null;
    is_onboarding_complete?: boolean;
    employees_count: number;
    established_date: string;
    myRole?: string;
    myRoles?: Role[];
    myJobTitles?: JobTitle[];
    created_at: string;
    updated_at?: string;
};

export type CompanyCeoDetails = {
    id: number;
    name: string;
    username: string;
    email: string;
    phone?: string | null;
    profile_photo_url?: string | null;
    joined_at?: string | null;
    job_titles: string[];
    departments: string[];
};

export type AssignableUserOption = {
    id: number;
    name: string;
    username: string;
    email: string;
    phone?: string | null;
};

export type CompaniesResponse = PaginatedData<Company>;
