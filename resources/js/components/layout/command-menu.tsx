import * as React from 'react';
import { router } from '@inertiajs/react';
import {
    CommandDialog,
    CommandEmpty,
    CommandGroup,
    CommandInput,
    CommandItem,
    CommandList,
    CommandSeparator,
    CommandShortcut,
} from '@/components/ui/command';
import {
    LayoutGrid,
    Users,
    Building2,
    Clock,
    Calculator,
    Calendar,
    Briefcase,
    ShieldAlert,
    CreditCard,
    Sun,
    Moon,
    Monitor,
    Globe,
    Settings,
    UserPlus,
    FileSpreadsheet,
    FileText,
    CheckCheck,
    Zap,
    Network,
    Shield,
} from 'lucide-react';
import { useAppearance } from '@/hooks/use-appearance';
import { useLanguage } from '@/hooks/use-language';
import usePermissions from '@/hooks/use-permissions';

interface CommandMenuProps {
    open: boolean;
    onOpenChange: (open: boolean) => void;
}

export function CommandMenu({ open, onOpenChange }: CommandMenuProps) {
    const { setTheme } = useAppearance();
    const { currentLanguage, changeLanguage, t } = useLanguage();
    const { can } = usePermissions();

    const runCommand = React.useCallback(
        (command: () => void) => {
            onOpenChange(false);
            command();
        },
        [onOpenChange]
    );

    return (
        <CommandDialog open={open} onOpenChange={onOpenChange}>
            <CommandInput placeholder={t('command.placeholder', 'Type a command, page name, or quick action...')} />
            <CommandList className="max-h-[380px]">
                <CommandEmpty>{t('command.noResults', 'No matching results found.')}</CommandEmpty>

                {/* Quick Enterprise Workflows */}
                <CommandGroup heading="Executive Quick Actions">
                    {can('employees.create') && (
                        <CommandItem onSelect={() => runCommand(() => router.visit(route('dashboard.employees.create')))}>
                            <UserPlus className="mr-2 h-4 w-4 text-muted-foreground" />
                            <span>Add New Employee</span>
                        </CommandItem>
                    )}
                    {can('job-requisitions.create') && (
                        <CommandItem onSelect={() => runCommand(() => router.visit(route('dashboard.job-requisitions.create')))}>
                            <FileSpreadsheet className="mr-2 h-4 w-4 text-muted-foreground" />
                            <span>Create Job Requisition</span>
                        </CommandItem>
                    )}
                    <CommandItem onSelect={() => runCommand(() => router.visit(route('dashboard.my-leaves.index')))}>
                        <Calendar className="mr-2 h-4 w-4 text-muted-foreground" />
                        <span>Submit Leave Request</span>
                    </CommandItem>
                </CommandGroup>

                <CommandSeparator />

                {/* Core Navigation */}
                <CommandGroup heading={t('command.navigation', 'Enterprise Modules')}>
                    <CommandItem onSelect={() => runCommand(() => router.visit(route('dashboard.index')))}>
                        <LayoutGrid className="mr-2 h-4 w-4 text-muted-foreground" />
                        <span>{t('nav.dashboard', 'Executive Dashboard')}</span>
                        <CommandShortcut>⌘ D</CommandShortcut>
                    </CommandItem>

                    {can('companies.view') && (
                        <CommandItem onSelect={() => runCommand(() => router.visit(route('dashboard.companies.index')))}>
                            <Building2 className="mr-2 h-4 w-4 text-muted-foreground" />
                            <span>{t('nav.companies', 'Subsidiaries & Companies')}</span>
                        </CommandItem>
                    )}

                    {can('employees.view') && (
                        <CommandItem onSelect={() => runCommand(() => router.visit(route('dashboard.employees.index')))}>
                            <Users className="mr-2 h-4 w-4 text-muted-foreground" />
                            <span>{t('nav.employees', 'Employees Directory')}</span>
                            <CommandShortcut>⌘ E</CommandShortcut>
                        </CommandItem>
                    )}

                    {can('departments.view') && (
                        <CommandItem onSelect={() => runCommand(() => router.visit(route('dashboard.departments.index')))}>
                            <Network className="mr-2 h-4 w-4" />
                            <span>{t('nav.departments', 'Departments & Org Structure')}</span>
                        </CommandItem>
                    )}

                    {can('job-postings.view') && (
                        <CommandItem onSelect={() => runCommand(() => router.visit(route('dashboard.job-postings.index')))}>
                            <Briefcase className="mr-2 h-4 w-4" />
                            <span>{t('nav.jobPostings', 'Job Postings')}</span>
                        </CommandItem>
                    )}

                    {can('approval-policies.view') && (
                        <CommandItem onSelect={() => runCommand(() => router.visit(route('dashboard.approval-policies.index')))}>
                            <CheckCheck className="mr-2 h-4 w-4" />
                            <span>{t('nav.approvalPolicies', 'Approval Policies')}</span>
                        </CommandItem>
                    )}

                    {can('roles.view') && (
                        <CommandItem onSelect={() => runCommand(() => router.visit(route('dashboard.roles.index')))}>
                            <ShieldAlert className="mr-2 h-4 w-4" />
                            <span>{t('nav.roles', 'Roles & Permissions')}</span>
                        </CommandItem>
                    )}

                    {can('abilities.view') && (
                        <CommandItem onSelect={() => runCommand(() => router.visit(route('dashboard.abilities.index')))}>
                            <Zap className="mr-2 h-4 w-4" />
                            <span>{t('nav.abilities', 'Abilities & Scopes')}</span>
                        </CommandItem>
                    )}
                </CommandGroup>

                <CommandSeparator />

                {/* Self Service */}
                <CommandGroup heading="My Workspace">
                    <CommandItem onSelect={() => runCommand(() => router.visit(route('dashboard.my-attendance.index')))}>
                        <Clock className="mr-2 h-4 w-4" />
                        <span>{t('nav.myAttendance', 'My Attendance')}</span>
                    </CommandItem>
                    <CommandItem onSelect={() => runCommand(() => router.visit(route('dashboard.my-leaves.index')))}>
                        <Calendar className="mr-2 h-4 w-4" />
                        <span>{t('nav.myLeaves', 'My Leaves')}</span>
                    </CommandItem>
                    <CommandItem onSelect={() => runCommand(() => router.visit(route('dashboard.my-payroll.index')))}>
                        <Calculator className="mr-2 h-4 w-4" />
                        <span>{t('nav.myPayroll', 'My Payroll & Payslips')}</span>
                    </CommandItem>
                </CommandGroup>

                <CommandSeparator />

                {/* Preferences */}
                <CommandGroup heading={t('command.theme', 'Appearance & Theme')}>
                    <CommandItem onSelect={() => runCommand(() => setTheme('light'))}>
                        <Sun className="mr-2 h-4 w-4" />
                        <span>Light Mode</span>
                    </CommandItem>
                    <CommandItem onSelect={() => runCommand(() => setTheme('dark'))}>
                        <Moon className="mr-2 h-4 w-4" />
                        <span>Dark Mode</span>
                    </CommandItem>
                    <CommandItem onSelect={() => runCommand(() => setTheme('system'))}>
                        <Monitor className="mr-2 h-4 w-4" />
                        <span>System Default</span>
                    </CommandItem>
                </CommandGroup>

                <CommandSeparator />

                {/* Language */}
                <CommandGroup heading={t('command.language', 'Language & Direction')}>
                    <CommandItem onSelect={() => runCommand(() => changeLanguage('en'))}>
                        <Globe className="mr-2 h-4 w-4" />
                        <span>English (US)</span>
                        {currentLanguage === 'en' && <CommandShortcut>✓</CommandShortcut>}
                    </CommandItem>
                    <CommandItem onSelect={() => runCommand(() => changeLanguage('ar'))}>
                        <Globe className="mr-2 h-4 w-4" />
                        <span>العربية (Arabic - RTL)</span>
                        {currentLanguage === 'ar' && <CommandShortcut>✓</CommandShortcut>}
                    </CommandItem>
                </CommandGroup>
            </CommandList>
        </CommandDialog>
    );
}
