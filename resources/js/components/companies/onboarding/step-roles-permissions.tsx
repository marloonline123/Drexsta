import * as React from 'react';
import { router } from '@inertiajs/react';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Badge } from '@/components/ui/badge';
import { Checkbox } from '@/components/ui/checkbox';
import InputError from '@/components/input-error';
import { useLanguage } from '@/hooks/use-language';
import { cn } from '@/lib/utils';
import { type Company } from '@/types/companies';
import { type OnboardingPresets, type OnboardingRoleItem } from '@/types/onboarding';
import {
    ArrowLeft,
    ArrowRight,
    CheckSquare,
    Crown,
    Plus,
    RotateCcw,
    Search,
    ShieldCheck,
    Square,
    Trash2,
} from 'lucide-react';

interface StepRolesPermissionsProps {
    company: Company;
    savedRoles: OnboardingRoleItem[];
    presets: OnboardingPresets;
    permissionGroups: Record<string, string[]>;
    onBack: () => void;
}

const CUSTOM_ROLE_SUGGESTIONS = ['CTO', 'COO', 'CFO', 'Team Lead', 'Accountant', 'Office Manager', 'Auditor'];

function formatLabel(slug: string): string {
    return slug
        .split(/[-_]/)
        .map((part) => (part.toLowerCase() === 'hr' || part.toLowerCase() === 'it' ? part.toUpperCase() : part.charAt(0).toUpperCase() + part.slice(1)))
        .join(' ');
}

export default function StepRolesPermissions({
    company,
    savedRoles,
    presets,
    permissionGroups,
    onBack,
}: StepRolesPermissionsProps) {
    const { t, isRTL } = useLanguage();

    const initialRoles = React.useMemo<OnboardingRoleItem[]>(() => {
        if (savedRoles.length > 0) {
            return savedRoles.map((r) => ({
                id: r.id,
                name: r.name,
                permissions: [...r.permissions],
            }));
        }

        return presets.default_roles.map((r) => ({
            id: null,
            name: r.name,
            permissions: [...r.permissions],
        }));
    }, [savedRoles, presets.default_roles]);

    const [roles, setRoles] = React.useState<OnboardingRoleItem[]>(initialRoles);
    const [activeRoleIdx, setActiveRoleIdx] = React.useState<number>(0);
    const [newRoleName, setNewRoleName] = React.useState('');
    const [permSearch, setPermSearch] = React.useState('');
    const [processing, setProcessing] = React.useState(false);
    const [errors, setErrors] = React.useState<Record<string, string>>({});

    const allFlatPermissions = React.useMemo(() => {
        const list: string[] = [];
        Object.entries(permissionGroups).forEach(([category, actions]) => {
            actions.forEach((action) => list.push(`${category}.${action}`));
        });
        return list;
    }, [permissionGroups]);

    const activeRole = roles[activeRoleIdx] ?? roles[0];

    const activePreset = React.useMemo(() => {
        if (!activeRole) return null;
        return presets.default_roles.find(
            (p) => p.name.toLowerCase() === activeRole.name.toLowerCase()
        );
    }, [activeRole, presets.default_roles]);

    const togglePermission = (perm: string) => {
        setRoles((prev) =>
            prev.map((role, idx) => {
                if (idx !== activeRoleIdx) return role;
                const exists = role.permissions.includes(perm);
                return {
                    ...role,
                    permissions: exists
                        ? role.permissions.filter((p) => p !== perm)
                        : [...role.permissions, perm],
                };
            })
        );
    };

    const toggleCategory = (category: string, actions: string[]) => {
        const categoryPerms = actions.map((a) => `${category}.${a}`);
        setRoles((prev) =>
            prev.map((role, idx) => {
                if (idx !== activeRoleIdx) return role;
                const allSelected = categoryPerms.every((p) => role.permissions.includes(p));
                if (allSelected) {
                    return {
                        ...role,
                        permissions: role.permissions.filter((p) => !categoryPerms.includes(p)),
                    };
                }
                const merged = Array.from(new Set([...role.permissions, ...categoryPerms]));
                return { ...role, permissions: merged };
            })
        );
    };

    const selectAllForActiveRole = () => {
        setRoles((prev) =>
            prev.map((role, idx) =>
                idx === activeRoleIdx ? { ...role, permissions: [...allFlatPermissions] } : role
            )
        );
    };

    const clearAllForActiveRole = () => {
        setRoles((prev) =>
            prev.map((role, idx) => (idx === activeRoleIdx ? { ...role, permissions: [] } : role))
        );
    };

    const resetActiveRoleToRecommended = () => {
        if (!activePreset) return;
        setRoles((prev) =>
            prev.map((role, idx) =>
                idx === activeRoleIdx
                    ? { ...role, permissions: [...activePreset.permissions] }
                    : role
            )
        );
    };

    const addCustomRole = (nameInput?: string) => {
        const trimmed = (nameInput ?? newRoleName).trim();
        if (!trimmed) return;
        if (roles.some((r) => r.name.toLowerCase() === trimmed.toLowerCase())) {
            const existingIdx = roles.findIndex((r) => r.name.toLowerCase() === trimmed.toLowerCase());
            setActiveRoleIdx(existingIdx);
            setNewRoleName('');
            return;
        }

        const employeePreset = presets.default_roles.find((r) => r.name === 'Employee');
        const nextRoles = [
            ...roles,
            {
                id: null,
                name: trimmed,
                permissions: employeePreset ? [...employeePreset.permissions] : [],
            },
        ];
        setRoles(nextRoles);
        setActiveRoleIdx(nextRoles.length - 1);
        setNewRoleName('');
    };

    const removeRole = (idxToRemove: number) => {
        const target = roles[idxToRemove];
        if (!target || target.name === 'CEO') return;
        const next = roles.filter((_, idx) => idx !== idxToRemove);
        setRoles(next);
        if (activeRoleIdx >= next.length) {
            setActiveRoleIdx(Math.max(0, next.length - 1));
        }
    };

    const filteredGroups = React.useMemo(() => {
        const q = permSearch.trim().toLowerCase();
        if (!q) return Object.entries(permissionGroups);

        return Object.entries(permissionGroups)
            .map(([category, actions]) => {
                if (category.toLowerCase().includes(q) || formatLabel(category).toLowerCase().includes(q)) {
                    return [category, actions] as [string, string[]];
                }
                const matchedActions = actions.filter(
                    (a) =>
                        a.toLowerCase().includes(q) ||
                        formatLabel(a).toLowerCase().includes(q) ||
                        `${category}.${a}`.toLowerCase().includes(q)
                );
                return [category, matchedActions] as [string, string[]];
            })
            .filter(([, actions]) => actions.length > 0);
    }, [permSearch, permissionGroups]);

    const handleSubmit = (e: React.FormEvent) => {
        e.preventDefault();
        setProcessing(true);
        setErrors({});

        router.put(
            route('companies.onboarding.save-roles', { company: company.slug }),
            { roles },
            {
                preserveScroll: true,
                onError: (err) => setErrors(err as Record<string, string>),
                onFinish: () => setProcessing(false),
            }
        );
    };

    const unusedRoleSuggestions = CUSTOM_ROLE_SUGGESTIONS.filter(
        (suggestion) => !roles.some((r) => r.name.toLowerCase() === suggestion.toLowerCase())
    );

    return (
        <form onSubmit={handleSubmit} className="space-y-6">
            <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
                {/* Left Column: Roles List & Quick Role Creator (4 cols) */}
                <Card className="lg:col-span-4 rounded-2xl border-border/80 shadow-xs lg:sticky lg:top-36">
                    <CardHeader className="pb-3 border-b border-border/60">
                        <div className="flex items-center justify-between">
                            <CardTitle className="text-base font-bold flex items-center gap-2">
                                <ShieldCheck className="h-4.5 w-4.5" />
                                {t('onboarding.step2.rolesTitle', 'Company Roles')}
                            </CardTitle>
                            <Badge variant="secondary" className="text-xs">
                                {roles.length} {t('onboarding.step2.rolesCount', 'roles')}
                            </Badge>
                        </div>
                        <CardDescription className="text-xs">
                            {t(
                                'onboarding.step2.rolesSubtitle',
                                'Default enterprise roles were auto-created. Select any role to customize its permissions.'
                            )}
                        </CardDescription>
                    </CardHeader>

                    <CardContent className="p-3 space-y-3">
                        {/* Role Items */}
                        <div className="space-y-1.5 max-h-[360px] overflow-y-auto pr-0.5">
                            {roles.map((role, idx) => {
                                const isActive = idx === activeRoleIdx;
                                const isCeo = role.name === 'CEO';
                                const presetInfo = presets.default_roles.find(
                                    (p) => p.name.toLowerCase() === role.name.toLowerCase()
                                );

                                return (
                                    <div
                                        key={idx}
                                        onClick={() => setActiveRoleIdx(idx)}
                                        className={cn(
                                            'group flex items-center justify-between gap-2 p-3 rounded-xl border transition-all cursor-pointer',
                                            isActive
                                                ? 'bg-primary text-primary-foreground border-primary shadow-xs'
                                                : 'bg-background hover:bg-muted/70 text-foreground border-border/70'
                                        )}
                                    >
                                        <div className="min-w-0 flex-1">
                                            <div className="flex items-center gap-1.5">
                                                {isCeo && (
                                                    <Crown
                                                        className={cn(
                                                            'h-3.5 w-3.5 shrink-0',
                                                            isActive ? 'text-primary-foreground' : 'text-amber-500'
                                                        )}
                                                    />
                                                )}
                                                <span className="text-xs font-bold truncate">{role.name}</span>
                                                {presetInfo?.badge && (
                                                    <span
                                                        className={cn(
                                                            'text-[10px] px-1.5 py-0.2 rounded font-medium truncate',
                                                            isActive
                                                                ? 'bg-primary-foreground/15 text-primary-foreground'
                                                                : 'bg-muted text-muted-foreground'
                                                        )}
                                                    >
                                                        {presetInfo.badge}
                                                    </span>
                                                )}
                                            </div>
                                            <p
                                                className={cn(
                                                    'text-[11px] mt-0.5',
                                                    isActive ? 'text-primary-foreground/80' : 'text-muted-foreground'
                                                )}
                                            >
                                                {role.permissions.length} / {allFlatPermissions.length}{' '}
                                                {t('onboarding.step2.permissionsEnabled', 'permissions')}
                                            </p>
                                        </div>

                                        {!isCeo && (
                                            <button
                                                type="button"
                                                onClick={(e) => {
                                                    e.stopPropagation();
                                                    removeRole(idx);
                                                }}
                                                title={t('common.delete', 'Remove role')}
                                                className={cn(
                                                    'p-1.5 rounded-lg opacity-70 hover:opacity-100 transition-colors cursor-pointer',
                                                    isActive
                                                        ? 'hover:bg-primary-foreground/20 text-primary-foreground'
                                                        : 'hover:bg-destructive/10 text-muted-foreground hover:text-destructive'
                                                )}
                                            >
                                                <Trash2 className="h-3.5 w-3.5" />
                                            </button>
                                        )}
                                    </div>
                                );
                            })}
                        </div>

                        {/* Add Custom Role + 1-Click Role Suggestions */}
                        <div className="pt-2 border-t border-border/60 space-y-2">
                            <div className="flex gap-1.5">
                                <Input
                                    value={newRoleName}
                                    onChange={(e) => setNewRoleName(e.target.value)}
                                    onKeyDown={(e) => {
                                        if (e.key === 'Enter') {
                                            e.preventDefault();
                                            addCustomRole();
                                        }
                                    }}
                                    placeholder={t('onboarding.step2.addRolePlaceholder', 'Add custom role...')}
                                    className="h-9 text-xs"
                                />
                                <Button
                                    type="button"
                                    variant="secondary"
                                    size="sm"
                                    onClick={() => addCustomRole()}
                                    disabled={!newRoleName.trim()}
                                    className="h-9 px-3 shrink-0"
                                >
                                    <Plus className="h-4 w-4" />
                                </Button>
                            </div>

                            {unusedRoleSuggestions.length > 0 && (
                                <div className="flex flex-wrap gap-1">
                                    {unusedRoleSuggestions.slice(0, 5).map((suggestion) => (
                                        <button
                                            key={suggestion}
                                            type="button"
                                            onClick={() => addCustomRole(suggestion)}
                                            className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md text-[11px] bg-muted/50 hover:bg-muted text-muted-foreground hover:text-foreground border border-border/60 transition-colors cursor-pointer"
                                        >
                                            <Plus className="h-2.5 w-2.5" />
                                            <span>{suggestion}</span>
                                        </button>
                                    ))}
                                </div>
                            )}
                        </div>
                        <InputError message={errors.roles} />
                    </CardContent>
                </Card>

                {/* Right Column: Permission Checkboxes Matrix for Active Role (8 cols) */}
                <Card className="lg:col-span-8 rounded-2xl border-border/80 shadow-xs">
                    {activeRole && (
                        <>
                            <CardHeader className="pb-4 border-b border-border/60 space-y-3">
                                <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
                                    <div>
                                        <div className="flex items-center gap-2">
                                            <CardTitle className="text-lg font-bold">
                                                {activeRole.name}
                                            </CardTitle>
                                            <Badge variant="outline" className="text-xs font-mono">
                                                {activeRole.permissions.length} {t('onboarding.selected', 'selected')}
                                            </Badge>
                                        </div>
                                        <CardDescription className="text-xs mt-1">
                                            {activePreset?.description ||
                                                t(
                                                    'onboarding.step2.customRoleDesc',
                                                    'Custom company role. Check the permissions this role should hold.'
                                                )}
                                        </CardDescription>
                                    </div>

                                    <div className="flex flex-wrap items-center gap-1.5">
                                        {activePreset && (
                                            <Button
                                                type="button"
                                                variant="outline"
                                                size="sm"
                                                onClick={resetActiveRoleToRecommended}
                                                className="h-8 text-xs gap-1.5"
                                            >
                                                <RotateCcw className="h-3.5 w-3.5" />
                                                <span>{t('onboarding.resetRecommended', 'Recommended')}</span>
                                            </Button>
                                        )}
                                        <Button
                                            type="button"
                                            variant="outline"
                                            size="sm"
                                            onClick={selectAllForActiveRole}
                                            className="h-8 text-xs gap-1.5"
                                        >
                                            <CheckSquare className="h-3.5 w-3.5" />
                                            <span>{t('onboarding.selectAll', 'Select All')}</span>
                                        </Button>
                                        <Button
                                            type="button"
                                            variant="ghost"
                                            size="sm"
                                            onClick={clearAllForActiveRole}
                                            className="h-8 text-xs gap-1.5"
                                        >
                                            <Square className="h-3.5 w-3.5" />
                                            <span>{t('onboarding.clearAll', 'Clear')}</span>
                                        </Button>
                                    </div>
                                </div>

                                {/* Filter permissions */}
                                <div className="relative">
                                    <Search className="absolute left-3 rtl:left-auto rtl:right-3 top-1/2 -translate-y-1/2 h-3.5 w-3.5 text-muted-foreground" />
                                    <Input
                                        value={permSearch}
                                        onChange={(e) => setPermSearch(e.target.value)}
                                        placeholder={t(
                                            'onboarding.step2.searchPermissions',
                                            'Filter modules or permissions (e.g. payroll, employees, leaves)...'
                                        )}
                                        className="h-9 pl-9 rtl:pl-3 rtl:pr-9 text-xs bg-muted/30"
                                    />
                                </div>
                            </CardHeader>

                            <CardContent className="p-4 sm:p-5">
                                <div className="grid grid-cols-1 md:grid-cols-2 gap-3.5">
                                    {filteredGroups.map(([category, actions]) => {
                                        const categoryPerms = actions.map((a) => `${category}.${a}`);
                                        const selectedCount = categoryPerms.filter((p) =>
                                            activeRole.permissions.includes(p)
                                        ).length;
                                        const allSelected =
                                            categoryPerms.length > 0 && selectedCount === categoryPerms.length;
                                        const someSelected = selectedCount > 0 && !allSelected;

                                        return (
                                            <div
                                                key={category}
                                                className={cn(
                                                    'rounded-xl border p-3.5 transition-colors space-y-2.5',
                                                    selectedCount > 0
                                                        ? 'border-border bg-card'
                                                        : 'border-border/60 bg-muted/20'
                                                )}
                                            >
                                                {/* Category Header with Select-All Toggle */}
                                                <div className="flex items-center justify-between gap-2 pb-2 border-b border-border/50">
                                                    <label className="flex items-center gap-2 cursor-pointer select-none">
                                                        <Checkbox
                                                            checked={
                                                                allSelected
                                                                    ? true
                                                                    : someSelected
                                                                      ? 'indeterminate'
                                                                      : false
                                                            }
                                                            onCheckedChange={() => toggleCategory(category, actions)}
                                                        />
                                                        <span className="text-xs font-bold text-foreground">
                                                            {formatLabel(category)}
                                                        </span>
                                                    </label>

                                                    <span className="text-[10px] font-mono text-muted-foreground">
                                                        {selectedCount}/{categoryPerms.length}
                                                    </span>
                                                </div>

                                                {/* Individual Permission Checkboxes */}
                                                <div className="grid grid-cols-2 gap-2">
                                                    {actions.map((action) => {
                                                        const fullPerm = `${category}.${action}`;
                                                        const checked = activeRole.permissions.includes(fullPerm);

                                                        return (
                                                            <label
                                                                key={fullPerm}
                                                                className={cn(
                                                                    'flex items-center gap-2 px-2 py-1.5 rounded-lg text-xs cursor-pointer select-none transition-colors',
                                                                    checked
                                                                        ? 'bg-secondary/80 text-foreground font-medium'
                                                                        : 'text-muted-foreground hover:text-foreground hover:bg-muted/40'
                                                                )}
                                                            >
                                                                <Checkbox
                                                                    checked={checked}
                                                                    onCheckedChange={() => togglePermission(fullPerm)}
                                                                />
                                                                <span className="truncate">{formatLabel(action)}</span>
                                                            </label>
                                                        );
                                                    })}
                                                </div>
                                            </div>
                                        );
                                    })}
                                </div>
                            </CardContent>
                        </>
                    )}
                </Card>
            </div>

            {/* Bottom Navigation Bar */}
            <div className="sticky bottom-0 z-20 -mx-4 sm:mx-0 px-4 py-3.5 sm:p-4 bg-background/95 sm:bg-card/95 backdrop-blur-md border-t sm:border border-border/80 sm:rounded-2xl flex items-center justify-between gap-3 shadow-xs">
                <Button type="button" variant="outline" onClick={onBack} className="gap-2 h-10">
                    <ArrowLeft className={cn('h-4 w-4', isRTL && 'rotate-180')} />
                    <span>{t('common.back', 'Back')}</span>
                </Button>

                <div className="text-xs text-muted-foreground hidden md:block">
                    {roles.length} {t('onboarding.step2.rolesConfigured', 'roles configured for')} {company.name}
                </div>

                <Button type="submit" disabled={processing || roles.length === 0} className="gap-2 px-6 h-10 font-semibold">
                    <span>
                        {processing
                            ? t('companies.saving', 'Saving...')
                            : t('onboarding.saveAndContinue', 'Save & Continue')}
                    </span>
                    <ArrowRight className={cn('h-4 w-4', isRTL && 'rotate-180')} />
                </Button>
            </div>
        </form>
    );
}
