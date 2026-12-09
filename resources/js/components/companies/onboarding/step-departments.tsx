import * as React from 'react';
import { router } from '@inertiajs/react';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Badge } from '@/components/ui/badge';
import InputError from '@/components/input-error';
import { useLanguage } from '@/hooks/use-language';
import { cn } from '@/lib/utils';
import { type Company } from '@/types/companies';
import {
    type OnboardingDepartmentItem,
    type OnboardingDepartmentPreset,
    type OnboardingPresets,
} from '@/types/onboarding';
import {
    ArrowLeft,
    ArrowRight,
    Check,
    DollarSign,
    Network,
    Plus,
    Sparkles,
    Trash2,
} from 'lucide-react';

interface StepDepartmentsProps {
    company: Company;
    savedDepartments: OnboardingDepartmentItem[];
    presets: OnboardingPresets;
    onBack: () => void;
}

export default function StepDepartments({
    company,
    savedDepartments,
    presets,
    onBack,
}: StepDepartmentsProps) {
    const { t, isRTL } = useLanguage();

    // Match company industry to industry key
    const industryKey = React.useMemo(() => {
        const lower = (company.industry || '').toLowerCase();
        const found = presets.industries.find(
            (ind) => ind.name.toLowerCase() === lower || ind.key.toLowerCase() === lower
        );
        return found?.key ?? 'general';
    }, [company.industry, presets.industries]);

    const industryPresets = React.useMemo<OnboardingDepartmentPreset[]>(() => {
        return presets.departments.by_industry?.[industryKey] ?? [];
    }, [industryKey, presets.departments.by_industry]);

    const allSuggestedPresets = React.useMemo<OnboardingDepartmentPreset[]>(() => {
        const map = new Map<string, OnboardingDepartmentPreset>();
        [...industryPresets, ...presets.departments.universal].forEach((d) => {
            map.set(d.name.toLowerCase(), d);
        });
        return Array.from(map.values());
    }, [industryPresets, presets.departments.universal]);

    const initialDepartments = React.useMemo<OnboardingDepartmentItem[]>(() => {
        if (savedDepartments.length > 0) {
            return savedDepartments.map((d) => ({ ...d }));
        }
        // Smart default: pre-select essential industry + universal departments so user barely has to type!
        return allSuggestedPresets
            .filter((d) => d.essential)
            .map((d) => ({
                id: null,
                name: d.name,
                description: d.description,
                annual_budget: d.annual_budget,
            }));
    }, [savedDepartments, allSuggestedPresets]);

    const [departments, setDepartments] = React.useState<OnboardingDepartmentItem[]>(initialDepartments);
    const [customName, setCustomName] = React.useState('');
    const [customDesc, setCustomDesc] = React.useState('');
    const [processing, setProcessing] = React.useState(false);
    const [errors, setErrors] = React.useState<Record<string, string>>({});

    const isSelected = (name: string) =>
        departments.some((d) => d.name.toLowerCase() === name.toLowerCase());

    const togglePreset = (preset: OnboardingDepartmentPreset) => {
        if (isSelected(preset.name)) {
            setDepartments((prev) =>
                prev.filter((d) => d.name.toLowerCase() !== preset.name.toLowerCase())
            );
        } else {
            setDepartments((prev) => [
                ...prev,
                {
                    id: null,
                    name: preset.name,
                    description: preset.description,
                    annual_budget: preset.annual_budget,
                },
            ]);
        }
    };

    const selectEssentials = () => {
        setDepartments(
            allSuggestedPresets
                .filter((d) => d.essential)
                .map((d) => ({
                    id: null,
                    name: d.name,
                    description: d.description,
                    annual_budget: d.annual_budget,
                }))
        );
    };

    const selectAllRecommended = () => {
        setDepartments(
            allSuggestedPresets.map((d) => ({
                id: null,
                name: d.name,
                description: d.description,
                annual_budget: d.annual_budget,
            }))
        );
    };

    const addCustomDepartment = () => {
        const trimmed = customName.trim();
        if (!trimmed) return;
        if (isSelected(trimmed)) {
            setCustomName('');
            setCustomDesc('');
            return;
        }

        const matchedPreset = allSuggestedPresets.find(
            (p) => p.name.toLowerCase() === trimmed.toLowerCase()
        );

        setDepartments((prev) => [
            ...prev,
            {
                id: null,
                name: trimmed,
                description:
                    customDesc.trim() ||
                    matchedPreset?.description ||
                    `${trimmed} department operations and team management.`,
                annual_budget: matchedPreset?.annual_budget ?? 100000,
            },
        ]);
        setCustomName('');
        setCustomDesc('');
    };

    const updateDepartment = (index: number, patch: Partial<OnboardingDepartmentItem>) => {
        setDepartments((prev) => prev.map((item, idx) => (idx === index ? { ...item, ...patch } : item)));
    };

    const removeDepartment = (index: number) => {
        setDepartments((prev) => prev.filter((_, idx) => idx !== index));
    };

    const autocompleteMatches = React.useMemo(() => {
        const q = customName.trim().toLowerCase();
        if (!q) return [];
        return allSuggestedPresets
            .filter((p) => !isSelected(p.name) && p.name.toLowerCase().includes(q))
            .slice(0, 5);
    }, [customName, allSuggestedPresets, departments]);

    const handleSubmit = (e: React.FormEvent) => {
        e.preventDefault();
        setProcessing(true);
        setErrors({});

        router.put(
            route('companies.onboarding.save-departments', { company: company.slug }),
            { departments },
            {
                preserveScroll: true,
                onError: (err) => setErrors(err as Record<string, string>),
                onFinish: () => setProcessing(false),
            }
        );
    };

    return (
        <form onSubmit={handleSubmit} className="space-y-6">
            {/* Suggested Presets Card */}
            <Card className="rounded-2xl border-border/80 shadow-xs">
                <CardHeader className="pb-4 border-b border-border/60">
                    <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
                        <div>
                            <CardTitle className="text-lg font-bold flex items-center gap-2">
                                <Network className="h-5 w-5" />
                                {t('onboarding.step3.title', 'Organizational Departments')}
                            </CardTitle>
                            <CardDescription className="text-xs mt-1">
                                {t(
                                    'onboarding.step3.subtitle',
                                    'Click to toggle recommended departments for your industry, or add custom business units.'
                                )}
                            </CardDescription>
                        </div>

                        <div className="flex flex-wrap items-center gap-1.5">
                            <Button type="button" variant="outline" size="sm" onClick={selectEssentials} className="h-8 text-xs">
                                {t('onboarding.selectEssentials', 'Core Essentials')}
                            </Button>
                            <Button
                                type="button"
                                variant="outline"
                                size="sm"
                                onClick={selectAllRecommended}
                                className="h-8 text-xs"
                            >
                                {t('onboarding.selectAllRecommended', 'Full Suite')}
                            </Button>
                            <Button
                                type="button"
                                variant="ghost"
                                size="sm"
                                onClick={() => setDepartments([])}
                                className="h-8 text-xs"
                            >
                                {t('onboarding.clearAll', 'Clear')}
                            </Button>
                        </div>
                    </div>
                </CardHeader>

                <CardContent className="pt-5 space-y-5">
                    {/* Industry-Tailored Suggestions */}
                    {industryPresets.length > 0 && (
                        <div className="space-y-2">
                            <p className="text-xs font-bold uppercase tracking-wider text-muted-foreground flex items-center gap-1.5">
                                <Sparkles className="h-3.5 w-3.5 text-foreground" />
                                {t('onboarding.recommendedFor', 'Tailored for')} {company.industry}
                            </p>
                            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2.5">
                                {industryPresets.map((preset) => {
                                    const active = isSelected(preset.name);
                                    return (
                                        <button
                                            key={preset.name}
                                            type="button"
                                            onClick={() => togglePreset(preset)}
                                            className={cn(
                                                'flex items-start gap-2.5 p-3 rounded-xl border text-left rtl:text-right transition-all cursor-pointer',
                                                active
                                                    ? 'bg-primary text-primary-foreground border-primary shadow-2xs'
                                                    : 'bg-muted/30 hover:bg-muted/70 text-foreground border-border/70'
                                            )}
                                        >
                                            <div
                                                className={cn(
                                                    'mt-0.5 flex h-5 w-5 shrink-0 items-center justify-center rounded-md border text-xs',
                                                    active
                                                        ? 'bg-primary-foreground text-primary border-primary-foreground'
                                                        : 'border-border bg-background'
                                                )}
                                            >
                                                {active && <Check className="h-3 w-3" />}
                                            </div>
                                            <div className="min-w-0 flex-1">
                                                <p className="text-xs font-bold truncate">{preset.name}</p>
                                                <p
                                                    className={cn(
                                                        'text-[11px] line-clamp-2 mt-0.5',
                                                        active ? 'text-primary-foreground/80' : 'text-muted-foreground'
                                                    )}
                                                >
                                                    {preset.description}
                                                </p>
                                            </div>
                                        </button>
                                    );
                                })}
                            </div>
                        </div>
                    )}

                    {/* Universal Core Departments */}
                    <div className="space-y-2">
                        <p className="text-xs font-bold uppercase tracking-wider text-muted-foreground">
                            {t('onboarding.step3.coreDepartments', 'Universal Business Departments')}
                        </p>
                        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2.5">
                            {presets.departments.universal.map((preset) => {
                                const active = isSelected(preset.name);
                                return (
                                    <button
                                        key={preset.name}
                                        type="button"
                                        onClick={() => togglePreset(preset)}
                                        className={cn(
                                            'flex items-start gap-2.5 p-3 rounded-xl border text-left rtl:text-right transition-all cursor-pointer',
                                            active
                                                ? 'bg-primary text-primary-foreground border-primary shadow-2xs'
                                                : 'bg-background hover:bg-muted/60 text-foreground border-border/70'
                                        )}
                                    >
                                        <div
                                            className={cn(
                                                'mt-0.5 flex h-5 w-5 shrink-0 items-center justify-center rounded-md border text-xs',
                                                active
                                                    ? 'bg-primary-foreground text-primary border-primary-foreground'
                                                    : 'border-border bg-muted/40'
                                            )}
                                        >
                                            {active && <Check className="h-3 w-3" />}
                                        </div>
                                        <div className="min-w-0 flex-1">
                                            <div className="flex items-center gap-1.5">
                                                <p className="text-xs font-bold truncate">{preset.name}</p>
                                                {preset.essential && (
                                                    <span
                                                        className={cn(
                                                            'text-[9px] px-1.5 py-0 rounded font-semibold uppercase',
                                                            active
                                                                ? 'bg-primary-foreground/20 text-primary-foreground'
                                                                : 'bg-secondary text-muted-foreground'
                                                        )}
                                                    >
                                                        Core
                                                    </span>
                                                )}
                                            </div>
                                            <p
                                                className={cn(
                                                    'text-[11px] line-clamp-2 mt-0.5',
                                                    active ? 'text-primary-foreground/80' : 'text-muted-foreground'
                                                )}
                                            >
                                                {preset.description}
                                            </p>
                                        </div>
                                    </button>
                                );
                            })}
                        </div>
                    </div>

                    {/* Quick Add Custom Department Bar */}
                    <div className="pt-3 border-t border-border/60 space-y-2">
                        <Label className="text-xs font-semibold">
                            {t('onboarding.step3.addCustom', 'Add Custom Department')}
                        </Label>
                        <div className="flex flex-col sm:flex-row gap-2">
                            <Input
                                value={customName}
                                onChange={(e) => setCustomName(e.target.value)}
                                onKeyDown={(e) => {
                                    if (e.key === 'Enter') {
                                        e.preventDefault();
                                        addCustomDepartment();
                                    }
                                }}
                                placeholder={t('onboarding.step3.customNamePlaceholder', 'e.g. Research & Innovation')}
                                className="h-10 sm:w-64"
                            />
                            <Input
                                value={customDesc}
                                onChange={(e) => setCustomDesc(e.target.value)}
                                onKeyDown={(e) => {
                                    if (e.key === 'Enter') {
                                        e.preventDefault();
                                        addCustomDepartment();
                                    }
                                }}
                                placeholder={t('onboarding.step3.customDescPlaceholder', 'Optional description...')}
                                className="h-10 flex-1"
                            />
                            <Button
                                type="button"
                                variant="secondary"
                                onClick={addCustomDepartment}
                                disabled={!customName.trim()}
                                className="h-10 gap-1.5 shrink-0"
                            >
                                <Plus className="h-4 w-4" />
                                <span>{t('common.add', 'Add')}</span>
                            </Button>
                        </div>

                        {autocompleteMatches.length > 0 && (
                            <div className="flex flex-wrap gap-1.5">
                                {autocompleteMatches.map((match) => (
                                    <button
                                        key={match.name}
                                        type="button"
                                        onClick={() => {
                                            togglePreset(match);
                                            setCustomName('');
                                        }}
                                        className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md text-xs bg-secondary hover:bg-muted text-foreground border border-border/70 cursor-pointer"
                                    >
                                        <Plus className="h-3 w-3" />
                                        <span>{match.name}</span>
                                    </button>
                                ))}
                            </div>
                        )}
                    </div>
                </CardContent>
            </Card>

            {/* Selected Departments Review & Fine-Tuning */}
            <Card className="rounded-2xl border-border/80 shadow-xs">
                <CardHeader className="pb-3 border-b border-border/60">
                    <div className="flex items-center justify-between">
                        <CardTitle className="text-sm font-bold">
                            {t('onboarding.step3.selectedHeading', 'Selected Departments to Provision')}
                        </CardTitle>
                        <Badge variant="outline" className="text-xs font-mono">
                            {departments.length} {t('onboarding.selected', 'selected')}
                        </Badge>
                    </div>
                </CardHeader>
                <CardContent className="p-4">
                    {departments.length === 0 ? (
                        <p className="text-xs text-muted-foreground text-center py-6">
                            {t('onboarding.step3.emptyWarning', 'Select at least one department above to continue.')}
                        </p>
                    ) : (
                        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                            {departments.map((dept, idx) => (
                                <div
                                    key={idx}
                                    className="p-3.5 rounded-xl border border-border/80 bg-muted/20 space-y-2.5"
                                >
                                    <div className="flex items-center justify-between gap-2">
                                        <Input
                                            value={dept.name}
                                            onChange={(e) => updateDepartment(idx, { name: e.target.value })}
                                            className="h-8 text-xs font-bold bg-background"
                                        />
                                        <div className="relative w-32 shrink-0">
                                            <DollarSign className="absolute left-2 top-1/2 -translate-y-1/2 h-3 w-3 text-muted-foreground" />
                                            <Input
                                                type="number"
                                                min={0}
                                                value={dept.annual_budget}
                                                onChange={(e) =>
                                                    updateDepartment(idx, {
                                                        annual_budget: Number(e.target.value) || 0,
                                                    })
                                                }
                                                title={t('onboarding.step3.annualBudget', 'Annual Budget')}
                                                className="h-8 pl-6 text-xs font-mono bg-background"
                                            />
                                        </div>
                                        <Button
                                            type="button"
                                            variant="ghost"
                                            size="icon"
                                            onClick={() => removeDepartment(idx)}
                                            className="h-8 w-8 shrink-0 text-muted-foreground hover:text-destructive"
                                        >
                                            <Trash2 className="h-3.5 w-3.5" />
                                        </Button>
                                    </div>

                                    <Input
                                        value={dept.description}
                                        onChange={(e) => updateDepartment(idx, { description: e.target.value })}
                                        placeholder={t('onboarding.step3.descPlaceholder', 'Department responsibility...')}
                                        className="h-8 text-xs bg-background text-muted-foreground focus:text-foreground"
                                    />
                                </div>
                            ))}
                        </div>
                    )}
                    <InputError message={errors.departments} />
                </CardContent>
            </Card>

            {/* Bottom Navigation */}
            <div className="sticky bottom-0 z-20 -mx-4 sm:mx-0 px-4 py-3.5 sm:p-4 bg-background/95 sm:bg-card/95 backdrop-blur-md border-t sm:border border-border/80 sm:rounded-2xl flex items-center justify-between gap-3 shadow-xs">
                <Button type="button" variant="outline" onClick={onBack} className="gap-2 h-10">
                    <ArrowLeft className={cn('h-4 w-4', isRTL && 'rotate-180')} />
                    <span>{t('common.back', 'Back')}</span>
                </Button>

                <div className="text-xs text-muted-foreground hidden sm:block">
                    {departments.length} {t('onboarding.step3.deptsReady', 'departments ready')}
                </div>

                <Button
                    type="submit"
                    disabled={processing || departments.length === 0}
                    className="gap-2 px-6 h-10 font-semibold"
                >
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
