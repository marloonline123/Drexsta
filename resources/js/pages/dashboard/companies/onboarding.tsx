import * as React from 'react';
import { Head, router, usePage } from '@inertiajs/react';
import { AnimatePresence, motion, useReducedMotion } from 'framer-motion';
import OnboardingLayout, { type OnboardingStepMeta } from '@/layouts/onboarding-layout';
import StepCompanyProfile from '@/components/companies/onboarding/step-company-profile';
import StepRolesPermissions from '@/components/companies/onboarding/step-roles-permissions';
import StepDepartments from '@/components/companies/onboarding/step-departments';
import StepEmploymentTypes from '@/components/companies/onboarding/step-employment-types';
import StepJobTitles from '@/components/companies/onboarding/step-job-titles';
import StepAbilities from '@/components/companies/onboarding/step-abilities';
import StepApprovalPolicies from '@/components/companies/onboarding/step-approval-policies';
import StepAssignOwner from '@/components/companies/onboarding/step-assign-owner';
import { useLanguage } from '@/hooks/use-language';
import { type Auth, type PageProps } from '@/types';
import { type CompanyOnboardingPageProps } from '@/types/onboarding';
import {
    BadgeCheck,
    Briefcase,
    Building2,
    Crown,
    GitBranch,
    KeyRound,
    Network,
    ShieldCheck,
} from 'lucide-react';

export default function CompanyOnboardingPage({
    company,
    currentStep,
    maxUnlockedStep,
    isInitialSystemOnboarding,
    incompleteDrafts,
    savedRoles,
    savedDepartments,
    savedEmploymentTypes,
    savedJobTitles,
    savedAbilities,
    savedApprovalPolicies,
    presets,
    permissionGroups,
    existingUsers,
}: CompanyOnboardingPageProps) {
    const { t, isRTL } = useLanguage();
    const { auth } = usePage<PageProps>().props;
    const currentUser = (auth as Auth).user;
    const shouldReduceMotion = useReducedMotion();

    // Track transition direction (+1 forward, -1 backward) per choreograph skill rules
    const prevStepRef = React.useRef<number>(currentStep);
    const rawDirection = currentStep >= prevStepRef.current ? 1 : -1;
    const slideDirection = isRTL ? -rawDirection : rawDirection;

    React.useEffect(() => {
        prevStepRef.current = currentStep;
    }, [currentStep]);

    const navigateToStep = React.useCallback(
        (targetStep: number) => {
            if (targetStep === currentStep || targetStep < 1 || targetStep > maxUnlockedStep) {
                return;
            }

            if (!company) return;

            router.get(
                route('companies.onboarding.show', { company: company.slug, step: targetStep }),
                {},
                {
                    preserveState: true,
                    preserveScroll: false,
                }
            );
        },
        [company, currentStep, maxUnlockedStep]
    );

    const stepsMeta = React.useMemo<OnboardingStepMeta[]>(
        () => [
            {
                id: 1,
                title: t('onboarding.steps.companyTitle', 'Company Profile'),
                shortTitle: t('onboarding.steps.companyShort', 'Company Info'),
                description: t('onboarding.steps.companyDesc', 'Identity & sector'),
                badge: company ? company.industry : undefined,
                icon: Building2,
            },
            {
                id: 2,
                title: t('onboarding.steps.rolesTitle', 'Roles & Permissions'),
                shortTitle: t('onboarding.steps.rolesShort', 'Roles & Access'),
                description: t('onboarding.steps.rolesDesc', 'Default roles & matrix'),
                badge: savedRoles.length > 0 ? `${savedRoles.length} ${t('onboarding.rolesLabel', 'roles')}` : undefined,
                icon: ShieldCheck,
            },
            {
                id: 3,
                title: t('onboarding.steps.departmentsTitle', 'Departments'),
                shortTitle: t('onboarding.steps.departmentsShort', 'Departments'),
                description: t('onboarding.steps.departmentsDesc', 'Business units'),
                badge:
                    savedDepartments.length > 0
                        ? `${savedDepartments.length} ${t('onboarding.unitsLabel', 'units')}`
                        : undefined,
                icon: Network,
            },
            {
                id: 4,
                title: t('onboarding.steps.employmentTypesTitle', 'Employment Types'),
                shortTitle: t('onboarding.steps.employmentTypesShort', 'Contract Types'),
                description: t('onboarding.steps.employmentTypesDesc', 'Work arrangements'),
                badge:
                    savedEmploymentTypes.length > 0
                        ? `${savedEmploymentTypes.length} ${t('onboarding.typesLabel', 'types')}`
                        : undefined,
                icon: Briefcase,
            },
            {
                id: 5,
                title: t('onboarding.steps.jobTitlesTitle', 'Job Titles'),
                shortTitle: t('onboarding.steps.jobTitlesShort', 'Job Titles'),
                description: t('onboarding.steps.jobTitlesDesc', 'Org designations'),
                badge:
                    savedJobTitles.length > 0
                        ? `${savedJobTitles.length} ${t('onboarding.titlesLabel', 'titles')}`
                        : undefined,
                icon: BadgeCheck,
            },
            {
                id: 6,
                title: t('onboarding.steps.abilitiesTitle', 'Approval Abilities'),
                shortTitle: t('onboarding.steps.abilitiesShort', 'Abilities'),
                description: t('onboarding.steps.abilitiesDesc', 'Approver capabilities'),
                badge:
                    savedAbilities.length > 0
                        ? `${savedAbilities.length} ${t('onboarding.abilitiesLabel', 'abilities')}`
                        : undefined,
                icon: KeyRound,
            },
            {
                id: 7,
                title: t('onboarding.steps.approvalPoliciesTitle', 'Approval Policies'),
                shortTitle: t('onboarding.steps.approvalPoliciesShort', 'Policies'),
                description: t('onboarding.steps.approvalPoliciesDesc', 'Approval workflows'),
                badge:
                    savedApprovalPolicies.length > 0
                        ? `${savedApprovalPolicies.length} ${t('onboarding.policiesLabel', 'policies')}`
                        : undefined,
                icon: GitBranch,
            },
            {
                id: 8,
                title: t('onboarding.steps.ownerTitle', 'CEO / Owner'),
                shortTitle: t('onboarding.steps.ownerShort', 'Assign Owner'),
                description: t('onboarding.steps.ownerDesc', 'Leadership & launch'),
                icon: Crown,
            },
        ],
        [
            t,
            company,
            savedRoles.length,
            savedDepartments.length,
            savedEmploymentTypes.length,
            savedJobTitles.length,
            savedAbilities.length,
            savedApprovalPolicies.length,
        ]
    );

    const activeStepMeta = stepsMeta.find((s) => s.id === currentStep) ?? stepsMeta[0];

    const stepVariants = {
        enter: (dir: number) => ({
            x: shouldReduceMotion ? 0 : dir * 18,
            opacity: shouldReduceMotion ? 1 : 0,
        }),
        center: {
            x: 0,
            opacity: 1,
        },
        exit: (dir: number) => ({
            x: shouldReduceMotion ? 0 : dir * -18,
            opacity: shouldReduceMotion ? 1 : 0,
        }),
    };

    return (
        <OnboardingLayout
            steps={stepsMeta}
            currentStep={currentStep}
            maxUnlockedStep={maxUnlockedStep}
            onSelectStep={navigateToStep}
            companyName={company?.name}
            isInitialSystemOnboarding={isInitialSystemOnboarding}
            incompleteDrafts={incompleteDrafts}
            activeCompanySlug={company?.slug}
        >
            <Head
                title={`${activeStepMeta.title} — ${
                    company?.name || t('onboarding.pageTitle', 'Company Onboarding')
                }`}
            />

            <div className="space-y-6">
                {/* Contextual Step Heading */}
                <div className="space-y-1">
                    <p className="text-xs font-bold uppercase tracking-[0.08em] text-muted-foreground">
                        {isInitialSystemOnboarding
                            ? t('onboarding.initialWelcomeTag', 'Initial Enterprise Workspace Setup')
                            : t('onboarding.newCompanyTag', 'New Company Onboarding Wizard')}{' '}
                        • {t('onboarding.stepOf', 'Step')} {currentStep} / 8
                    </p>
                    <h1 className="text-2xl sm:text-3xl font-extrabold tracking-tight text-foreground">
                        {activeStepMeta.title}
                    </h1>
                </div>

                {/* Single-container direction-aware step swap (no nested child stagger) */}
                <AnimatePresence mode="wait" custom={slideDirection} initial={false}>
                    <motion.div
                        key={`onboarding-step-${currentStep}-${company?.id ?? 'new'}`}
                        custom={slideDirection}
                        variants={stepVariants}
                        initial="enter"
                        animate="center"
                        exit="exit"
                        transition={{
                            duration: shouldReduceMotion ? 0 : 0.18,
                            ease: [0.16, 1, 0.3, 1],
                        }}
                    >
                        {currentStep === 1 && (
                            <StepCompanyProfile
                                company={company}
                                presets={presets}
                                userId={currentUser.id}
                            />
                        )}

                        {currentStep === 2 && company && (
                            <StepRolesPermissions
                                company={company}
                                savedRoles={savedRoles}
                                presets={presets}
                                permissionGroups={permissionGroups}
                                onBack={() => navigateToStep(1)}
                            />
                        )}

                        {currentStep === 3 && company && (
                            <StepDepartments
                                company={company}
                                savedDepartments={savedDepartments}
                                presets={presets}
                                onBack={() => navigateToStep(2)}
                            />
                        )}

                        {currentStep === 4 && company && (
                            <StepEmploymentTypes
                                company={company}
                                savedEmploymentTypes={savedEmploymentTypes}
                                presets={presets}
                                onBack={() => navigateToStep(3)}
                            />
                        )}

                        {currentStep === 5 && company && (
                            <StepJobTitles
                                company={company}
                                savedJobTitles={savedJobTitles}
                                savedDepartments={savedDepartments}
                                presets={presets}
                                onBack={() => navigateToStep(4)}
                            />
                        )}

                        {currentStep === 6 && company && (
                            <StepAbilities
                                company={company}
                                savedAbilities={savedAbilities}
                                onBack={() => navigateToStep(5)}
                            />
                        )}

                        {currentStep === 7 && company && (
                            <StepApprovalPolicies
                                company={company}
                                savedApprovalPolicies={savedApprovalPolicies}
                                savedAbilities={savedAbilities}
                                onBack={() => navigateToStep(6)}
                            />
                        )}

                        {currentStep === 8 && company && (
                            <StepAssignOwner
                                company={company}
                                currentUser={currentUser}
                                existingUsers={existingUsers}
                                savedRoles={savedRoles}
                                savedDepartments={savedDepartments}
                                savedEmploymentTypesCount={savedEmploymentTypes.length}
                                savedJobTitles={savedJobTitles}
                                onBack={() => navigateToStep(7)}
                            />
                        )}
                    </motion.div>
                </AnimatePresence>
            </div>
        </OnboardingLayout>
    );
}
