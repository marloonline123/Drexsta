<?php

/**
 * Centralized Company Onboarding Presets & Smart Suggestions Registry.
 *
 * Modify this single file to customize all autocomplete suggestions, default roles,
 * recommended permissions, departments, employment types, and job titles across
 * the multi-step company onboarding wizard.
 */

return [

    /*
    |--------------------------------------------------------------------------
    | Email & Contact Autocomplete Helpers
    |--------------------------------------------------------------------------
    */
    'email_prefixes' => [
        'contact',
        'info',
        'hr',
        'admin',
        'operations',
        'hello',
    ],

    'address_suggestions' => [
        'Headquarters — Main Business District',
        'Corporate Tower, Floor 4, Suite 400',
        'Innovation Park, Building B',
        'Remote-First / Distributed Organization',
    ],

    /*
    |--------------------------------------------------------------------------
    | Industries & 1-Click Company Description Templates
    |--------------------------------------------------------------------------
    | Use {company} in templates to automatically interpolate the company name.
    */
    'industries' => [
        [
            'key' => 'technology',
            'name' => 'Technology & SaaS',
            'templates' => [
                '{company} builds modern software products and digital infrastructure that help organizations scale securely and efficiently.',
                '{company} is a technology solutions provider specializing in cloud platforms, engineering excellence, and enterprise automation.',
            ],
        ],
        [
            'key' => 'finance',
            'name' => 'Finance & Banking',
            'templates' => [
                '{company} delivers trusted financial management, corporate advisory, and compliant fiscal operations for modern businesses.',
                '{company} provides institutional-grade financial services, treasury management, and strategic investment solutions.',
            ],
        ],
        [
            'key' => 'healthcare',
            'name' => 'Healthcare & Medical',
            'templates' => [
                '{company} is dedicated to delivering patient-centered healthcare services, clinical excellence, and reliable medical operations.',
                '{company} operates healthcare facilities and medical programs focused on quality care, safety, and operational compliance.',
            ],
        ],
        [
            'key' => 'retail',
            'name' => 'Retail & E-Commerce',
            'templates' => [
                '{company} is an omnichannel commerce company delivering curated products, seamless fulfillment, and exceptional customer care.',
                '{company} operates retail and digital storefronts built around reliable supply chains and memorable customer experiences.',
            ],
        ],
        [
            'key' => 'manufacturing',
            'name' => 'Manufacturing & Industrial',
            'templates' => [
                '{company} engineers and manufactures precision industrial products backed by rigorous quality control and lean operations.',
                '{company} specializes in high-reliability production, plant operations, and end-to-end supply chain execution.',
            ],
        ],
        [
            'key' => 'construction',
            'name' => 'Construction & Real Estate',
            'templates' => [
                '{company} develops, manages, and delivers commercial and residential real estate projects with disciplined engineering standards.',
                '{company} provides full-lifecycle construction management, property development, and site operations.',
            ],
        ],
        [
            'key' => 'logistics',
            'name' => 'Logistics & Supply Chain',
            'templates' => [
                '{company} coordinates regional and international freight, warehousing, and last-mile distribution with real-time visibility.',
                '{company} powers dependable supply chain, fleet, and fulfillment operations for commercial partners.',
            ],
        ],
        [
            'key' => 'consulting',
            'name' => 'Consulting & Professional Services',
            'templates' => [
                '{company} partners with organizations to solve complex strategic, operational, and organizational challenges.',
                '{company} is a professional advisory firm delivering measurable transformation, governance, and execution support.',
            ],
        ],
        [
            'key' => 'education',
            'name' => 'Education & Training',
            'templates' => [
                '{company} empowers learners and professionals through structured academic programs, modern curricula, and dedicated faculty.',
                '{company} delivers accredited educational and corporate training programs designed for measurable skill growth.',
            ],
        ],
        [
            'key' => 'marketing',
            'name' => 'Marketing, Media & Creative',
            'templates' => [
                '{company} crafts data-informed brand strategy, creative campaigns, and performance growth programs.',
                '{company} is a full-service media and creative agency driving brand authority and customer acquisition.',
            ],
        ],
        [
            'key' => 'hospitality',
            'name' => 'Hospitality, Food & Tourism',
            'templates' => [
                '{company} delivers elevated guest experiences, attentive service standards, and smooth multi-venue hospitality operations.',
            ],
        ],
        [
            'key' => 'general',
            'name' => 'General Enterprise & Operations',
            'templates' => [
                '{company} is a growth-focused organization committed to operational excellence, strong governance, and high-performing teams.',
            ],
        ],
    ],

    /*
    |--------------------------------------------------------------------------
    | Default Company Roles & Recommended Permissions
    |--------------------------------------------------------------------------
    | Automatically created for the company right after Step 1.
    | Users can toggle any permission checkbox or add custom roles in Step 2.
    */
    'default_roles' => [
        [
            'name' => 'CEO',
            'badge' => 'Executive Owner',
            'is_executive' => true,
            'description' => 'Full executive oversight across company settings, workforce, governance, payroll, and approvals.',
            'permissions' => [
                'companies.view', 'companies.edit', 'companies.assign_ceo',
                'users.view', 'users.create', 'users.edit', 'users.delete',
                'roles.view', 'roles.create', 'roles.edit', 'roles.delete',
                'employees.view', 'employees.create', 'employees.edit', 'employees.delete',
                'employees.assign-roles', 'employees.assign-abilities', 'employees.assign-job-titles', 'employees.assign-departments',
                'departments.view', 'departments.create', 'departments.edit', 'departments.delete',
                'job-titles.view', 'job-titles.create', 'job-titles.edit', 'job-titles.delete',
                'employment-types.view', 'employment-types.create', 'employment-types.edit', 'employment-types.delete',
                'holidays.view', 'holidays.create', 'holidays.edit', 'holidays.delete',
                'leaves.view', 'leaves.create', 'leaves.edit', 'leaves.delete',
                'leave-types.view', 'leave-types.create', 'leave-types.edit', 'leave-types.delete',
                'job-requisitions.view', 'job-requisitions.create', 'job-requisitions.edit', 'job-requisitions.delete',
                'job-postings.view', 'job-postings.create', 'job-postings.edit', 'job-postings.delete',
                'job-applications.view', 'job-applications.edit', 'job-applications.delete',
                'abilities.view', 'abilities.create', 'abilities.edit', 'abilities.delete',
                'approval-policies.edit',
                'attendance.view', 'attendance.manage',
                'payroll.view', 'payroll.manage',
                'payment-methods.view', 'payment-methods.create', 'payment-methods.edit', 'payment-methods.delete',
                'reports.view', 'reports.create',
                'settings.view', 'settings.manage',
            ],
        ],
        [
            'name' => 'HR Manager',
            'badge' => 'People & Culture',
            'is_executive' => false,
            'description' => 'Manages employee lifecycle, org structure, attendance, leaves, and talent acquisition.',
            'permissions' => [
                'employees.view', 'employees.create', 'employees.edit', 'employees.delete',
                'employees.assign-roles', 'employees.assign-abilities', 'employees.assign-job-titles', 'employees.assign-departments',
                'departments.view', 'departments.create', 'departments.edit', 'departments.delete',
                'job-titles.view', 'job-titles.create', 'job-titles.edit', 'job-titles.delete',
                'employment-types.view', 'employment-types.create', 'employment-types.edit', 'employment-types.delete',
                'holidays.view', 'holidays.create', 'holidays.edit', 'holidays.delete',
                'leaves.view', 'leaves.create', 'leaves.edit', 'leaves.delete',
                'leave-types.view', 'leave-types.create', 'leave-types.edit', 'leave-types.delete',
                'job-requisitions.view', 'job-requisitions.create', 'job-requisitions.edit', 'job-requisitions.delete',
                'job-postings.view', 'job-postings.create', 'job-postings.edit', 'job-postings.delete',
                'job-applications.view', 'job-applications.edit', 'job-applications.delete',
                'abilities.view', 'abilities.create', 'abilities.edit',
                'approval-policies.edit',
                'attendance.view', 'attendance.manage',
                'roles.view',
                'reports.view',
            ],
        ],
        [
            'name' => 'Finance Manager',
            'badge' => 'Finance & Payroll',
            'is_executive' => false,
            'description' => 'Oversees payroll runs, disbursement methods, compensation visibility, and financial reporting.',
            'permissions' => [
                'payroll.view', 'payroll.manage',
                'payment-methods.view', 'payment-methods.create', 'payment-methods.edit', 'payment-methods.delete',
                'employees.view',
                'departments.view',
                'attendance.view',
                'leaves.view',
                'reports.view', 'reports.create',
            ],
        ],
        [
            'name' => 'Department Manager',
            'badge' => 'Team Leadership',
            'is_executive' => false,
            'description' => 'Leads a functional department, reviews team attendance & leaves, and opens hiring requisitions.',
            'permissions' => [
                'employees.view',
                'departments.view',
                'job-titles.view',
                'attendance.view', 'attendance.manage',
                'leaves.view', 'leaves.edit',
                'holidays.view',
                'job-requisitions.view', 'job-requisitions.create',
                'job-applications.view',
                'reports.view',
            ],
        ],
        [
            'name' => 'Recruiter',
            'badge' => 'Talent Acquisition',
            'is_executive' => false,
            'description' => 'Manages job requisitions, public job postings, candidate pipelines, and application reviews.',
            'permissions' => [
                'job-requisitions.view', 'job-requisitions.create', 'job-requisitions.edit',
                'job-postings.view', 'job-postings.create', 'job-postings.edit',
                'job-applications.view', 'job-applications.edit',
                'departments.view',
                'job-titles.view',
                'employment-types.view',
            ],
        ],
        [
            'name' => 'Employee',
            'badge' => 'Standard Member',
            'is_executive' => false,
            'description' => 'Standard company member with self-service access, holiday calendar, and team directory visibility.',
            'permissions' => [
                'employees.view',
                'departments.view',
                'holidays.view',
                'attendance.view',
            ],
        ],
    ],

    /*
    |--------------------------------------------------------------------------
    | Suggested Departments (Universal + Industry-Specific)
    |--------------------------------------------------------------------------
    */
    'departments' => [
        'universal' => [
            [
                'name' => 'Executive & Leadership',
                'description' => 'Corporate strategy, executive governance, and cross-functional leadership.',
                'annual_budget' => 250000,
                'essential' => true,
            ],
            [
                'name' => 'Human Resources',
                'description' => 'Talent acquisition, people operations, culture, performance, and workplace compliance.',
                'annual_budget' => 120000,
                'essential' => true,
            ],
            [
                'name' => 'Finance & Accounting',
                'description' => 'Financial planning, bookkeeping, payroll administration, and treasury controls.',
                'annual_budget' => 150000,
                'essential' => true,
            ],
            [
                'name' => 'Operations',
                'description' => 'Day-to-day business execution, process optimization, and vendor coordination.',
                'annual_budget' => 180000,
                'essential' => true,
            ],
            [
                'name' => 'Sales & Business Development',
                'description' => 'Revenue generation, client partnerships, account management, and pipeline growth.',
                'annual_budget' => 200000,
                'essential' => true,
            ],
            [
                'name' => 'Marketing & Communications',
                'description' => 'Brand positioning, demand generation, digital campaigns, and public relations.',
                'annual_budget' => 140000,
                'essential' => false,
            ],
            [
                'name' => 'Information Technology',
                'description' => 'Internal systems, cybersecurity, workplace tooling, and technical infrastructure.',
                'annual_budget' => 160000,
                'essential' => false,
            ],
            [
                'name' => 'Customer Support & Success',
                'description' => 'Client onboarding, issue resolution, retention, and service quality.',
                'annual_budget' => 110000,
                'essential' => false,
            ],
            [
                'name' => 'Legal & Compliance',
                'description' => 'Contracts, regulatory adherence, corporate risk management, and policies.',
                'annual_budget' => 100000,
                'essential' => false,
            ],
        ],

        'by_industry' => [
            'technology' => [
                [
                    'name' => 'Software Engineering',
                    'description' => 'Application architecture, frontend/backend development, and platform reliability.',
                    'annual_budget' => 350000,
                    'essential' => true,
                ],
                [
                    'name' => 'Product & Design',
                    'description' => 'Product management, UX/UI research, design systems, and roadmap discovery.',
                    'annual_budget' => 190000,
                    'essential' => true,
                ],
                [
                    'name' => 'QA & DevOps',
                    'description' => 'Automated testing, release engineering, cloud infrastructure, and SRE.',
                    'annual_budget' => 160000,
                    'essential' => false,
                ],
            ],
            'finance' => [
                [
                    'name' => 'Risk & Compliance',
                    'description' => 'Regulatory auditing, AML/KYC oversight, and financial risk assessment.',
                    'annual_budget' => 220000,
                    'essential' => true,
                ],
                [
                    'name' => 'Advisory & Wealth Management',
                    'description' => 'Client portfolio management, corporate advisory, and financial analysis.',
                    'annual_budget' => 260000,
                    'essential' => true,
                ],
            ],
            'healthcare' => [
                [
                    'name' => 'Clinical Operations',
                    'description' => 'Medical staff coordination, patient care workflows, and clinical standards.',
                    'annual_budget' => 320000,
                    'essential' => true,
                ],
                [
                    'name' => 'Patient Services & Admissions',
                    'description' => 'Patient intake, scheduling, billing support, and care coordination.',
                    'annual_budget' => 130000,
                    'essential' => true,
                ],
            ],
            'retail' => [
                [
                    'name' => 'Merchandising & Procurement',
                    'description' => 'Product sourcing, supplier negotiations, catalog curation, and pricing.',
                    'annual_budget' => 210000,
                    'essential' => true,
                ],
                [
                    'name' => 'Fulfillment & Inventory',
                    'description' => 'Warehousing, stock accuracy, order dispatch, and returns management.',
                    'annual_budget' => 190000,
                    'essential' => true,
                ],
            ],
            'manufacturing' => [
                [
                    'name' => 'Production & Assembly',
                    'description' => 'Plant floor manufacturing, shift scheduling, and throughput targets.',
                    'annual_budget' => 400000,
                    'essential' => true,
                ],
                [
                    'name' => 'Quality Assurance & Safety',
                    'description' => 'ISO standards, product inspection, and workplace EHS compliance.',
                    'annual_budget' => 150000,
                    'essential' => true,
                ],
            ],
            'construction' => [
                [
                    'name' => 'Project Engineering & Site Ops',
                    'description' => 'Field supervision, structural execution, subcontractors, and schedules.',
                    'annual_budget' => 380000,
                    'essential' => true,
                ],
            ],
            'logistics' => [
                [
                    'name' => 'Fleet & Dispatch Operations',
                    'description' => 'Route planning, carrier management, customs, and delivery SLAs.',
                    'annual_budget' => 290000,
                    'essential' => true,
                ],
            ],
        ],
    ],

    /*
    |--------------------------------------------------------------------------
    | Suggested Employment Types
    |--------------------------------------------------------------------------
    */
    'employment_types' => [
        [
            'name' => 'Full-Time',
            'description' => 'Permanent full-time employment with standard working hours and full company benefits.',
            'recommended' => true,
        ],
        [
            'name' => 'Part-Time',
            'description' => 'Reduced weekly hours with pro-rated compensation and flexible scheduling.',
            'recommended' => true,
        ],
        [
            'name' => 'Fixed-Term Contract',
            'description' => 'Time-bound employment contract defined for a specific duration or project milestone.',
            'recommended' => true,
        ],
        [
            'name' => 'Probation',
            'description' => 'Initial evaluation period for new hires prior to permanent confirmation.',
            'recommended' => true,
        ],
        [
            'name' => 'Freelance / Consultant',
            'description' => 'Independent contractor or external specialist engaged on deliverable or retainer terms.',
            'recommended' => false,
        ],
        [
            'name' => 'Internship',
            'description' => 'Structured training and mentorship placement for students and early-career talent.',
            'recommended' => false,
        ],
    ],

    /*
    |--------------------------------------------------------------------------
    | Suggested Job Titles (Mapped to Departments & Industries)
    |--------------------------------------------------------------------------
    */
    'job_titles' => [
        // Executive & Leadership
        [
            'title' => 'Chief Executive Officer (CEO)',
            'department' => 'Executive & Leadership',
            'description' => 'Leads overall corporate vision, strategy, governance, and executive performance.',
            'recommended' => true,
            'is_executive' => true,
        ],
        [
            'title' => 'Chief Operating Officer (COO)',
            'department' => 'Executive & Leadership',
            'description' => 'Oversees daily enterprise operations, cross-team execution, and scalability.',
            'recommended' => true,
            'is_executive' => false,
        ],
        [
            'title' => 'Chief Technology Officer (CTO)',
            'department' => 'Executive & Leadership',
            'industries' => ['technology'],
            'description' => 'Directs technical strategy, architecture, R&D, and engineering teams.',
            'recommended' => true,
            'is_executive' => false,
        ],
        [
            'title' => 'Chief Financial Officer (CFO)',
            'department' => 'Executive & Leadership',
            'description' => 'Heads financial strategy, capital planning, risk, and fiscal reporting.',
            'recommended' => false,
            'is_executive' => false,
        ],

        // Human Resources
        [
            'title' => 'HR Manager',
            'department' => 'Human Resources',
            'description' => 'Oversees people strategy, employee relations, policies, and HR operations.',
            'recommended' => true,
        ],
        [
            'title' => 'Talent Acquisition Specialist',
            'department' => 'Human Resources',
            'description' => 'Manages end-to-end sourcing, interviewing, and onboarding of new talent.',
            'recommended' => true,
        ],
        [
            'title' => 'People Operations Coordinator',
            'department' => 'Human Resources',
            'description' => 'Supports attendance, leave administration, employee records, and engagement.',
            'recommended' => false,
        ],

        // Finance & Accounting
        [
            'title' => 'Finance Manager',
            'department' => 'Finance & Accounting',
            'description' => 'Manages financial reporting, budgeting, cash flow, and audit readiness.',
            'recommended' => true,
        ],
        [
            'title' => 'Senior Accountant',
            'department' => 'Finance & Accounting',
            'description' => 'Handles general ledger reconciliations, payroll accounting, and tax filings.',
            'recommended' => true,
        ],
        [
            'title' => 'Payroll Specialist',
            'department' => 'Finance & Accounting',
            'description' => 'Executes monthly payroll cycles, deductions, bonuses, and salary disbursements.',
            'recommended' => false,
        ],

        // Operations
        [
            'title' => 'Operations Manager',
            'department' => 'Operations',
            'description' => 'Directs operational workflows, SLA compliance, and resource allocation.',
            'recommended' => true,
        ],
        [
            'title' => 'Operations Coordinator',
            'department' => 'Operations',
            'description' => 'Coordinates daily schedules, logistics, documentation, and internal support.',
            'recommended' => true,
        ],
        [
            'title' => 'Office & Facilities Administrator',
            'department' => 'Operations',
            'description' => 'Manages workplace facilities, procurement, and administrative services.',
            'recommended' => false,
        ],

        // Sales & Business Development
        [
            'title' => 'Sales Manager',
            'department' => 'Sales & Business Development',
            'description' => 'Leads sales targets, pipeline forecasting, and account executives.',
            'recommended' => true,
        ],
        [
            'title' => 'Account Executive',
            'department' => 'Sales & Business Development',
            'description' => 'Drives new business acquisition, demos, proposals, and deal closures.',
            'recommended' => true,
        ],
        [
            'title' => 'Business Development Representative',
            'department' => 'Sales & Business Development',
            'description' => 'Qualifies outbound/inbound leads and builds strategic partner opportunities.',
            'recommended' => false,
        ],

        // Marketing & Communications
        [
            'title' => 'Marketing Manager',
            'department' => 'Marketing & Communications',
            'description' => 'Plans and executes multi-channel marketing campaigns and brand growth.',
            'recommended' => true,
        ],
        [
            'title' => 'Digital Marketing Specialist',
            'department' => 'Marketing & Communications',
            'description' => 'Manages paid acquisition, SEO, content calendars, and analytics.',
            'recommended' => false,
        ],

        // Information Technology & Software Engineering
        [
            'title' => 'Engineering Manager',
            'department' => 'Software Engineering',
            'industries' => ['technology'],
            'description' => 'Leads engineering squads, technical delivery, code quality, and mentorship.',
            'recommended' => true,
        ],
        [
            'title' => 'Senior Software Engineer',
            'department' => 'Software Engineering',
            'industries' => ['technology'],
            'description' => 'Designs, builds, and maintains scalable production systems and APIs.',
            'recommended' => true,
        ],
        [
            'title' => 'Software Engineer',
            'department' => 'Software Engineering',
            'industries' => ['technology'],
            'description' => 'Develops application features, tests, and integrations across the stack.',
            'recommended' => true,
        ],
        [
            'title' => 'Product Manager',
            'department' => 'Product & Design',
            'industries' => ['technology'],
            'description' => 'Defines product vision, user stories, prioritization, and release outcomes.',
            'recommended' => true,
        ],
        [
            'title' => 'Product Designer (UI/UX)',
            'department' => 'Product & Design',
            'industries' => ['technology'],
            'description' => 'Crafts intuitive user journeys, wireframes, prototypes, and design systems.',
            'recommended' => true,
        ],
        [
            'title' => 'DevOps / Cloud Engineer',
            'department' => 'QA & DevOps',
            'industries' => ['technology'],
            'description' => 'Automates CI/CD pipelines, cloud infrastructure, observability, and security.',
            'recommended' => false,
        ],
        [
            'title' => 'QA Engineer',
            'department' => 'QA & DevOps',
            'industries' => ['technology'],
            'description' => 'Ensures release quality through automated and exploratory testing.',
            'recommended' => false,
        ],
        [
            'title' => 'IT Systems Administrator',
            'department' => 'Information Technology',
            'description' => 'Maintains corporate networks, identity access, hardware, and helpdesk.',
            'recommended' => true,
        ],

        // Customer Support & Legal
        [
            'title' => 'Customer Success Manager',
            'department' => 'Customer Support & Success',
            'description' => 'Guides key accounts to adoption milestones, renewals, and long-term value.',
            'recommended' => true,
        ],
        [
            'title' => 'Customer Support Specialist',
            'department' => 'Customer Support & Success',
            'description' => 'Resolves customer inquiries accurately across tickets, chat, and phone.',
            'recommended' => true,
        ],
        [
            'title' => 'Legal & Compliance Officer',
            'department' => 'Legal & Compliance',
            'description' => 'Reviews commercial agreements, regulatory filings, and internal governance.',
            'recommended' => true,
        ],

        // Industry Specialists
        [
            'title' => 'Risk & Compliance Analyst',
            'department' => 'Risk & Compliance',
            'industries' => ['finance'],
            'description' => 'Monitors regulatory compliance, operational controls, and risk exposure.',
            'recommended' => true,
        ],
        [
            'title' => 'Clinical Director',
            'department' => 'Clinical Operations',
            'industries' => ['healthcare'],
            'description' => 'Supervises clinical staff, treatment protocols, and quality of care.',
            'recommended' => true,
        ],
        [
            'title' => 'Store / Fulfillment Supervisor',
            'department' => 'Fulfillment & Inventory',
            'industries' => ['retail'],
            'description' => 'Leads warehouse or store floor teams, stock accuracy, and daily dispatch.',
            'recommended' => true,
        ],
        [
            'title' => 'Production Supervisor',
            'department' => 'Production & Assembly',
            'industries' => ['manufacturing'],
            'description' => 'Oversees manufacturing lines, safety compliance, and shift productivity.',
            'recommended' => true,
        ],
        [
            'title' => 'Site Project Engineer',
            'department' => 'Project Engineering & Site Ops',
            'industries' => ['construction'],
            'description' => 'Manages on-site construction schedules, contractors, and technical specs.',
            'recommended' => true,
        ],
        [
            'title' => 'Logistics & Dispatch Coordinator',
            'department' => 'Fleet & Dispatch Operations',
            'industries' => ['logistics'],
            'description' => 'Schedules shipments, manages fleet routing, and tracks delivery SLAs.',
            'recommended' => true,
        ],
    ],
];
