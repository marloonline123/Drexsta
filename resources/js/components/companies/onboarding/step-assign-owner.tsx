import * as React from 'react';
import { router } from '@inertiajs/react';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Badge } from '@/components/ui/badge';
import {
    Select,
    SelectContent,
    SelectItem,
    SelectTrigger,
    SelectValue,
} from '@/components/ui/select';
import InputError from '@/components/input-error';
import { useLanguage } from '@/hooks/use-language';
import { cn } from '@/lib/utils';
import { type User } from '@/types/user';
import { type Company } from '@/types/companies';
import {
    type OnboardingDepartmentItem,
    type OnboardingExistingUser,
    type OnboardingJobTitleItem,
    type OnboardingRoleItem,
} from '@/types/onboarding';
import {
    ArrowLeft,
    Check,
    CheckCircle2,
    Copy,
    Crown,
    Eye,
    EyeOff,
    KeyRound,
    Rocket,
    Search,
    ShieldCheck,
    UserCheck,
    UserPlus,
} from 'lucide-react';
import { toast } from 'sonner';

interface StepAssignOwnerProps {
    company: Company;
    currentUser: User;
    existingUsers: OnboardingExistingUser[];
    savedRoles: OnboardingRoleItem[];
    savedDepartments: OnboardingDepartmentItem[];
    savedEmploymentTypesCount: number;
    savedJobTitles: OnboardingJobTitleItem[];
    onBack: () => void;
}

function generateStrongPassword(): string {
    const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%&*';
    let result = '';
    for (let i = 0; i < 14; i++) {
        result += chars.charAt(Math.floor(Math.random() * chars.length));
    }
    return result;
}

export default function StepAssignOwner({
    company,
    currentUser,
    existingUsers,
    savedRoles,
    savedDepartments,
    savedEmploymentTypesCount,
    savedJobTitles,
    onBack,
}: StepAssignOwnerProps) {
    const { t, isRTL } = useLanguage();

    const defaultExecDeptId = React.useMemo(() => {
        const exec = savedDepartments.find((d) =>
            d.name.toLowerCase().includes('executive') || d.name.toLowerCase().includes('leadership')
        );
        return exec?.id ? String(exec.id) : 'none';
    }, [savedDepartments]);

    const defaultCeoTitleId = React.useMemo(() => {
        const ceo = savedJobTitles.find(
            (j) => j.title.toLowerCase().includes('ceo') || j.title.toLowerCase().includes('chief executive')
        );
        return ceo?.id ? String(ceo.id) : 'none';
    }, [savedJobTitles]);

    const isSystemAdmin = Boolean(currentUser.is_system_admin);
    const [mode, setMode] = React.useState<'existing' | 'create'>(
        isSystemAdmin && existingUsers.length === 0 ? 'create' : 'existing'
    );
    const [selectedUserId, setSelectedUserId] = React.useState<number>(
        isSystemAdmin ? (existingUsers[0]?.id ?? 0) : currentUser.id
    );
    const [userSearch, setUserSearch] = React.useState('');

    // New user fields
    const [newName, setNewName] = React.useState('');
    const [newUsername, setNewUsername] = React.useState('');
    const [usernameTouched, setUsernameTouched] = React.useState(false);
    const [newEmail, setNewEmail] = React.useState('');
    const [newPhone, setNewPhone] = React.useState('');
    const [newPassword, setNewPassword] = React.useState(() => generateStrongPassword());
    const [showPassword, setShowPassword] = React.useState(false);

    // Optional placement
    const [departmentId, setDepartmentId] = React.useState<string>(defaultExecDeptId);
    const [jobTitleId, setJobTitleId] = React.useState<string>(defaultCeoTitleId);

    const [processing, setProcessing] = React.useState(false);
    const [errors, setErrors] = React.useState<Record<string, string>>({});

    // Auto-suggest username from full name unless user manually edited username
    React.useEffect(() => {
        if (usernameTouched) return;
        const suggested = newName
            .trim()
            .toLowerCase()
            .replace(/[^a-z0-9\s]/g, '')
            .replace(/\s+/g, '.')
            .slice(0, 30);
        setNewUsername(suggested);
    }, [newName, usernameTouched]);

    // Smart domain email chip for new CEO user
    const companyDomain = React.useMemo(() => {
        if (company.email && company.email.includes('@')) {
            return company.email.split('@')[1];
        }
        const cleaned = company.name.toLowerCase().replace(/[^a-z0-9]/g, '');
        return cleaned ? `${cleaned}.com` : 'company.com';
    }, [company.email, company.name]);

    const newUserEmailSuggestions = React.useMemo(() => {
        const firstName = newName.trim().split(/\s+/)[0]?.toLowerCase().replace(/[^a-z0-9]/g, '');
        const list = [`ceo@${companyDomain}`];
        if (firstName) {
            list.unshift(`${firstName}@${companyDomain}`);
        }
        return list;
    }, [newName, companyDomain]);

    const filteredUsers = React.useMemo(() => {
        const q = userSearch.trim().toLowerCase();
        if (!q) return existingUsers;
        return existingUsers.filter(
            (u) =>
                u.name.toLowerCase().includes(q) ||
                u.email.toLowerCase().includes(q) ||
                (u.username && u.username.toLowerCase().includes(q))
        );
    }, [existingUsers, userSearch]);

    const ceoRole = savedRoles.find((r) => r.name === 'CEO');

    const handleCopyPassword = async () => {
        try {
            await navigator.clipboard.writeText(newPassword);
            toast.success(t('onboarding.step6.passwordCopied', 'Password copied to clipboard'));
        } catch {
            // ignore
        }
    };

    const handleSubmit = (e: React.FormEvent) => {
        e.preventDefault();
        setProcessing(true);
        setErrors({});

        const payload: Record<string, unknown> = {
            mode,
            department_id: departmentId !== 'none' ? Number(departmentId) : null,
            job_title_id: jobTitleId !== 'none' ? Number(jobTitleId) : null,
        };

        if (mode === 'existing') {
            payload.user_id = selectedUserId;
        } else {
            payload.name = newName;
            payload.username = newUsername || null;
            payload.email = newEmail;
            payload.phone = newPhone || null;
            payload.password = newPassword;
        }

        router.post(
            route('companies.onboarding.complete', { company: company.slug }),
            payload as Record<string, string | number | null>,
            {
                preserveScroll: true,
                onError: (err) => setErrors(err as Record<string, string>),
                onFinish: () => setProcessing(false),
            }
        );
    };

    return (
        <form onSubmit={handleSubmit} className="space-y-6">
            <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
                {/* Left Column: Select or Create CEO / Owner (8 cols) */}
                <div className="lg:col-span-8 space-y-6">
                    <Card className="rounded-2xl border-border/80 shadow-xs">
                        <CardHeader className="pb-4 border-b border-border/60 space-y-4">
                            <div>
                                <CardTitle className="text-lg font-bold flex items-center gap-2">
                                    <Crown className="h-5 w-5 text-amber-500" />
                                    {t('onboarding.step6.title', 'Assign Company Owner / CEO')}
                                </CardTitle>
                                <CardDescription className="text-xs mt-1">
                                    {t(
                                        'onboarding.step6.subtitle',
                                        'Select an existing user or create a new executive account to lead this company with the CEO role.'
                                    )}
                                </CardDescription>
                            </div>

                            {/* Segmented Mode Switcher */}
                            <div className="grid grid-cols-2 gap-2 p-1 rounded-xl bg-muted/60 border border-border/60">
                                <button
                                    type="button"
                                    onClick={() => setMode('existing')}
                                    className={cn(
                                        'flex items-center justify-center gap-2 py-2 px-3 rounded-lg text-xs font-bold transition-all cursor-pointer',
                                        mode === 'existing'
                                            ? 'bg-background text-foreground shadow-xs border border-border/70'
                                            : 'text-muted-foreground hover:text-foreground'
                                    )}
                                >
                                    <UserCheck className="h-4 w-4" />
                                    <span>{t('onboarding.step6.selectExisting', 'Select Existing User')}</span>
                                </button>
                                <button
                                    type="button"
                                    onClick={() => setMode('create')}
                                    className={cn(
                                        'flex items-center justify-center gap-2 py-2 px-3 rounded-lg text-xs font-bold transition-all cursor-pointer',
                                        mode === 'create'
                                            ? 'bg-background text-foreground shadow-xs border border-border/70'
                                            : 'text-muted-foreground hover:text-foreground'
                                    )}
                                >
                                    <UserPlus className="h-4 w-4" />
                                    <span>{t('onboarding.step6.createNew', 'Create New User')}</span>
                                </button>
                            </div>
                        </CardHeader>

                        <CardContent className="pt-5 space-y-5">
                            {mode === 'existing' ? (
                                <div className="space-y-4">
                                    {/* 1-Click Assign Myself Shortcut (disabled for System Admin) */}
                                    {!isSystemAdmin && (
                                        <button
                                            type="button"
                                            onClick={() => setSelectedUserId(currentUser.id)}
                                            className={cn(
                                                'w-full flex items-center justify-between gap-3 p-3.5 rounded-xl border text-left rtl:text-right transition-all cursor-pointer',
                                                selectedUserId === currentUser.id
                                                    ? 'bg-primary text-primary-foreground border-primary shadow-xs'
                                                    : 'bg-secondary/50 hover:bg-secondary text-foreground border-border/80'
                                            )}
                                        >
                                            <div className="flex items-center gap-3 min-w-0">
                                                <div
                                                    className={cn(
                                                        'flex h-9 w-9 shrink-0 items-center justify-center rounded-lg font-bold text-xs',
                                                        selectedUserId === currentUser.id
                                                            ? 'bg-primary-foreground/15 text-primary-foreground'
                                                            : 'bg-background text-foreground border border-border'
                                                    )}
                                                >
                                                    {currentUser.name.slice(0, 2).toUpperCase()}
                                                </div>
                                                <div className="min-w-0">
                                                    <div className="flex items-center gap-2">
                                                        <span className="text-xs font-bold truncate">
                                                            {currentUser.name}
                                                        </span>
                                                        <Badge
                                                            variant={selectedUserId === currentUser.id ? 'secondary' : 'outline'}
                                                            className="text-[10px]"
                                                        >
                                                            {t('onboarding.step6.assignMyself', 'Assign Myself')}
                                                        </Badge>
                                                    </div>
                                                    <p
                                                        className={cn(
                                                            'text-[11px] truncate',
                                                            selectedUserId === currentUser.id
                                                                ? 'text-primary-foreground/80'
                                                                : 'text-muted-foreground'
                                                        )}
                                                    >
                                                        {currentUser.email}
                                                    </p>
                                                </div>
                                            </div>

                                            {selectedUserId === currentUser.id && (
                                                <Check className="h-4 w-4 shrink-0" />
                                            )}
                                        </button>
                                    )}

                                    {/* Search other existing users */}
                                    {(isSystemAdmin ? existingUsers.length > 0 : existingUsers.length > 1) && (
                                        <div className="space-y-2.5">
                                            <div className="relative">
                                                <Search className="absolute left-3 rtl:left-auto rtl:right-3 top-1/2 -translate-y-1/2 h-3.5 w-3.5 text-muted-foreground" />
                                                <Input
                                                    value={userSearch}
                                                    onChange={(e) => setUserSearch(e.target.value)}
                                                    placeholder={t(
                                                        'onboarding.step6.searchUsers',
                                                        'Search users by name, username, or email...'
                                                    )}
                                                    className="h-9 pl-9 rtl:pl-3 rtl:pr-9 text-xs"
                                                />
                                            </div>

                                            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 max-h-60 overflow-y-auto pr-0.5">
                                                {filteredUsers
                                                    .filter((u) => u.id !== currentUser.id)
                                                    .map((u) => {
                                                        const active = selectedUserId === u.id;
                                                        return (
                                                            <button
                                                                key={u.id}
                                                                type="button"
                                                                onClick={() => setSelectedUserId(u.id)}
                                                                className={cn(
                                                                    'flex items-center justify-between gap-2 p-3 rounded-xl border text-left rtl:text-right transition-all cursor-pointer',
                                                                    active
                                                                        ? 'bg-primary text-primary-foreground border-primary'
                                                                        : 'bg-background hover:bg-muted/60 text-foreground border-border/70'
                                                                )}
                                                            >
                                                                <div className="min-w-0">
                                                                    <p className="text-xs font-bold truncate">{u.name}</p>
                                                                    <p
                                                                        className={cn(
                                                                            'text-[11px] truncate',
                                                                            active
                                                                                ? 'text-primary-foreground/80'
                                                                                : 'text-muted-foreground'
                                                                        )}
                                                                    >
                                                                        {u.email}
                                                                    </p>
                                                                </div>
                                                                {active && <Check className="h-4 w-4 shrink-0" />}
                                                            </button>
                                                        );
                                                    })}
                                            </div>
                                        </div>
                                    )}
                                    <InputError message={errors.user_id} />
                                </div>
                            ) : (
                                /* Create New CEO User Form */
                                <div className="space-y-4">
                                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                                        <div className="space-y-1.5">
                                            <Label htmlFor="owner-name" className="text-xs font-semibold">
                                                {t('onboarding.step6.fullName', 'Full Name')} <span className="text-destructive">*</span>
                                            </Label>
                                            <Input
                                                id="owner-name"
                                                value={newName}
                                                onChange={(e) => setNewName(e.target.value)}
                                                placeholder="e.g. Sarah Connor"
                                                required={mode === 'create'}
                                                className="h-10"
                                            />
                                            <InputError message={errors.name} />
                                        </div>

                                        <div className="space-y-1.5">
                                            <Label htmlFor="owner-username" className="text-xs font-semibold">
                                                {t('onboarding.step6.username', 'Username (Auto-suggested)')}
                                            </Label>
                                            <Input
                                                id="owner-username"
                                                value={newUsername}
                                                onChange={(e) => {
                                                    setUsernameTouched(true);
                                                    setNewUsername(e.target.value);
                                                }}
                                                placeholder="sarah.connor"
                                                className="h-10 font-mono text-xs"
                                            />
                                            <InputError message={errors.username} />
                                        </div>
                                    </div>

                                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                                        <div className="space-y-1.5">
                                            <Label htmlFor="owner-email" className="text-xs font-semibold">
                                                {t('onboarding.step6.email', 'Email Address')} <span className="text-destructive">*</span>
                                            </Label>
                                            <Input
                                                id="owner-email"
                                                type="email"
                                                value={newEmail}
                                                onChange={(e) => setNewEmail(e.target.value)}
                                                placeholder={`ceo@${companyDomain}`}
                                                required={mode === 'create'}
                                                className="h-10"
                                            />
                                            <div className="flex flex-wrap gap-1 pt-0.5">
                                                {newUserEmailSuggestions.map((em) => (
                                                    <button
                                                        key={em}
                                                        type="button"
                                                        onClick={() => setNewEmail(em)}
                                                        className="px-2 py-0.5 rounded-md text-[11px] bg-muted/50 hover:bg-muted text-muted-foreground hover:text-foreground border border-border/60 cursor-pointer"
                                                    >
                                                        {em}
                                                    </button>
                                                ))}
                                            </div>
                                            <InputError message={errors.email} />
                                        </div>

                                        <div className="space-y-1.5">
                                            <Label htmlFor="owner-phone" className="text-xs font-semibold">
                                                {t('onboarding.step6.phone', 'Phone (Optional)')}
                                            </Label>
                                            <Input
                                                id="owner-phone"
                                                type="tel"
                                                value={newPhone}
                                                onChange={(e) => setNewPhone(e.target.value)}
                                                placeholder="+1 (555) 100-2000"
                                                className="h-10"
                                            />
                                            <InputError message={errors.phone} />
                                        </div>
                                    </div>

                                    {/* Password with 1-Click Generator & Copy */}
                                    <div className="space-y-1.5">
                                        <div className="flex items-center justify-between">
                                            <Label htmlFor="owner-password" className="text-xs font-semibold">
                                                {t('onboarding.step6.password', 'Initial Password')} <span className="text-destructive">*</span>
                                            </Label>
                                            <button
                                                type="button"
                                                onClick={() => setNewPassword(generateStrongPassword())}
                                                className="inline-flex items-center gap-1 text-[11px] font-semibold text-foreground hover:underline cursor-pointer"
                                            >
                                                <KeyRound className="h-3 w-3" />
                                                <span>{t('onboarding.step6.generatePassword', 'Generate Strong Password')}</span>
                                            </button>
                                        </div>

                                        <div className="flex gap-2">
                                            <div className="relative flex-1">
                                                <Input
                                                    id="owner-password"
                                                    type={showPassword ? 'text' : 'password'}
                                                    value={newPassword}
                                                    onChange={(e) => setNewPassword(e.target.value)}
                                                    required={mode === 'create'}
                                                    className="h-10 pr-10 font-mono text-xs"
                                                />
                                                <button
                                                    type="button"
                                                    onClick={() => setShowPassword((s) => !s)}
                                                    className="absolute right-3 top-1/2 -translate-y-1/2 text-muted-foreground hover:text-foreground cursor-pointer"
                                                >
                                                    {showPassword ? (
                                                        <EyeOff className="h-4 w-4" />
                                                    ) : (
                                                        <Eye className="h-4 w-4" />
                                                    )}
                                                </button>
                                            </div>
                                            <Button
                                                type="button"
                                                variant="outline"
                                                onClick={handleCopyPassword}
                                                className="h-10 gap-1.5 shrink-0 text-xs"
                                            >
                                                <Copy className="h-3.5 w-3.5" />
                                                <span>{t('common.copy', 'Copy')}</span>
                                            </Button>
                                        </div>
                                        <InputError message={errors.password} />
                                    </div>
                                </div>
                            )}

                            {/* Optional Organizational Placement */}
                            <div className="pt-4 border-t border-border/60 grid grid-cols-1 sm:grid-cols-2 gap-4">
                                <div className="space-y-1.5">
                                    <Label className="text-xs font-semibold">
                                        {t('onboarding.step6.assignTitle', 'Executive Job Title (Optional)')}
                                    </Label>
                                    <Select value={jobTitleId} onValueChange={setJobTitleId}>
                                        <SelectTrigger className="h-10 text-xs">
                                            <SelectValue placeholder="Select job title" />
                                        </SelectTrigger>
                                        <SelectContent>
                                            <SelectItem value="none">
                                                {t('onboarding.noneSelected', 'None')}
                                            </SelectItem>
                                            {savedJobTitles
                                                .filter((j) => j.id)
                                                .map((j) => (
                                                    <SelectItem key={j.id!} value={String(j.id)}>
                                                        {j.title}
                                                    </SelectItem>
                                                ))}
                                        </SelectContent>
                                    </Select>
                                </div>

                                <div className="space-y-1.5">
                                    <Label className="text-xs font-semibold">
                                        {t('onboarding.step6.assignDept', 'Primary Department (Optional)')}
                                    </Label>
                                    <Select value={departmentId} onValueChange={setDepartmentId}>
                                        <SelectTrigger className="h-10 text-xs">
                                            <SelectValue placeholder="Select department" />
                                        </SelectTrigger>
                                        <SelectContent>
                                            <SelectItem value="none">
                                                {t('onboarding.noneSelected', 'None')}
                                            </SelectItem>
                                            {savedDepartments
                                                .filter((d) => d.id)
                                                .map((d) => (
                                                    <SelectItem key={d.id!} value={String(d.id)}>
                                                        {d.name}
                                                    </SelectItem>
                                                ))}
                                        </SelectContent>
                                    </Select>
                                </div>
                            </div>
                        </CardContent>
                    </Card>
                </div>

                {/* Right Column: Launch Summary & Granted Governance Card (4 cols) */}
                <Card className="lg:col-span-4 rounded-2xl border-border/80 shadow-xs lg:sticky lg:top-36 overflow-hidden">
                    <CardHeader className="pb-3 border-b border-border/60 bg-muted/30">
                        <CardTitle className="text-sm font-bold flex items-center gap-2">
                            <ShieldCheck className="h-4 w-4" />
                            {t('onboarding.step6.summaryTitle', 'Workspace Launch Summary')}
                        </CardTitle>
                        <CardDescription className="text-xs">
                            {company.name} • {company.industry}
                        </CardDescription>
                    </CardHeader>

                    <CardContent className="p-4 space-y-4 text-xs">
                        <div className="grid grid-cols-2 gap-2.5">
                            <div className="p-2.5 rounded-xl bg-muted/40 border border-border/60">
                                <p className="text-[11px] text-muted-foreground">Roles</p>
                                <p className="text-base font-extrabold font-mono text-foreground">{savedRoles.length}</p>
                            </div>
                            <div className="p-2.5 rounded-xl bg-muted/40 border border-border/60">
                                <p className="text-[11px] text-muted-foreground">Departments</p>
                                <p className="text-base font-extrabold font-mono text-foreground">
                                    {savedDepartments.length}
                                </p>
                            </div>
                            <div className="p-2.5 rounded-xl bg-muted/40 border border-border/60">
                                <p className="text-[11px] text-muted-foreground">Contract Types</p>
                                <p className="text-base font-extrabold font-mono text-foreground">
                                    {savedEmploymentTypesCount}
                                </p>
                            </div>
                            <div className="p-2.5 rounded-xl bg-muted/40 border border-border/60">
                                <p className="text-[11px] text-muted-foreground">Job Titles</p>
                                <p className="text-base font-extrabold font-mono text-foreground">
                                    {savedJobTitles.length}
                                </p>
                            </div>
                        </div>

                        <div className="p-3 rounded-xl bg-emerald-500/10 border border-emerald-500/20 space-y-2">
                            <p className="font-bold text-emerald-800 dark:text-emerald-300 flex items-center gap-1.5">
                                <CheckCircle2 className="h-3.5 w-3.5 shrink-0" />
                                {t('onboarding.step6.ceoPrivileges', 'Executive Privileges Applied')}
                            </p>
                            <ul className="space-y-1 text-[11px] text-muted-foreground">
                                <li>• Attached to company as <strong>Manager</strong></li>
                                <li>
                                    • Assigned <strong>CEO</strong> role ({ceoRole?.permissions.length ?? 'All'} permissions)
                                </li>
                                <li>• Activates workspace & approval workflows</li>
                            </ul>
                        </div>
                    </CardContent>
                </Card>
            </div>

            {/* Final Completion Bar */}
            <div className="sticky bottom-0 z-20 -mx-4 sm:mx-0 px-4 py-3.5 sm:p-4 bg-background/95 sm:bg-card/95 backdrop-blur-md border-t sm:border border-border/80 sm:rounded-2xl flex items-center justify-between gap-3 shadow-xs">
                <Button type="button" variant="outline" onClick={onBack} className="gap-2 h-10">
                    <ArrowLeft className={cn('h-4 w-4', isRTL && 'rotate-180')} />
                    <span>{t('common.back', 'Back')}</span>
                </Button>

                <Button
                    type="submit"
                    disabled={
                        processing ||
                        (mode === 'create' && (!newName.trim() || !newEmail.trim() || newPassword.length < 8))
                    }
                    className="gap-2 px-6 h-10 font-bold"
                >
                    <Rocket className="h-4 w-4" />
                    <span>
                        {processing
                            ? t('onboarding.step6.launching', 'Finalizing Workspace...')
                            : t('onboarding.step6.completeButton', 'Complete Onboarding & Launch')}
                    </span>
                </Button>
            </div>
        </form>
    );
}
