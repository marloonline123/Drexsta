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
    type OnboardingEmploymentTypeItem,
    type OnboardingEmploymentTypePreset,
    type OnboardingPresets,
} from '@/types/onboarding';
import {
    ArrowLeft,
    ArrowRight,
    Briefcase,
    Check,
    Plus,
    Trash2,
} from 'lucide-react';

interface StepEmploymentTypesProps {
    company: Company;
    savedEmploymentTypes: OnboardingEmploymentTypeItem[];
    presets: OnboardingPresets;
    onBack: () => void;
}

export default function StepEmploymentTypes({
    company,
    savedEmploymentTypes,
    presets,
    onBack,
}: StepEmploymentTypesProps) {
    const { t, isRTL } = useLanguage();

    const initialTypes = React.useMemo<OnboardingEmploymentTypeItem[]>(() => {
        if (savedEmploymentTypes.length > 0) {
            return savedEmploymentTypes.map((item) => ({ ...item }));
        }
        return presets.employment_types
            .filter((item) => item.recommended)
            .map((item) => ({
                id: null,
                name: item.name,
                description: item.description,
            }));
    }, [savedEmploymentTypes, presets.employment_types]);

    const [types, setTypes] = React.useState<OnboardingEmploymentTypeItem[]>(initialTypes);
    const [customName, setCustomName] = React.useState('');
    const [customDesc, setCustomDesc] = React.useState('');
    const [processing, setProcessing] = React.useState(false);
    const [errors, setErrors] = React.useState<Record<string, string>>({});

    const isSelected = (name: string) =>
        types.some((item) => item.name.toLowerCase() === name.toLowerCase());

    const togglePreset = (preset: OnboardingEmploymentTypePreset) => {
        if (isSelected(preset.name)) {
            setTypes((prev) =>
                prev.filter((item) => item.name.toLowerCase() !== preset.name.toLowerCase())
            );
        } else {
            setTypes((prev) => [
                ...prev,
                {
                    id: null,
                    name: preset.name,
                    description: preset.description,
                },
            ]);
        }
    };

    const selectRecommended = () => {
        setTypes(
            presets.employment_types
                .filter((p) => p.recommended)
                .map((p) => ({ id: null, name: p.name, description: p.description }))
        );
    };

    const selectAllPresets = () => {
        setTypes(
            presets.employment_types.map((p) => ({
                id: null,
                name: p.name,
                description: p.description,
            }))
        );
    };

    const addCustomType = () => {
        const trimmed = customName.trim();
        if (!trimmed || isSelected(trimmed)) {
            setCustomName('');
            setCustomDesc('');
            return;
        }
        setTypes((prev) => [
            ...prev,
            {
                id: null,
                name: trimmed,
                description:
                    customDesc.trim() || `${trimmed} arrangement and contract classification.`,
            },
        ]);
        setCustomName('');
        setCustomDesc('');
    };

    const updateType = (index: number, patch: Partial<OnboardingEmploymentTypeItem>) => {
        setTypes((prev) => prev.map((item, idx) => (idx === index ? { ...item, ...patch } : item)));
    };

    const removeType = (index: number) => {
        setTypes((prev) => prev.filter((_, idx) => idx !== index));
    };

    const handleSubmit = (e: React.FormEvent) => {
        e.preventDefault();
        setProcessing(true);
        setErrors({});

        router.put(
            route('companies.onboarding.save-employment-types', { company: company.slug }),
            { employment_types: types },
            {
                preserveScroll: true,
                onError: (err) => setErrors(err as Record<string, string>),
                onFinish: () => setProcessing(false),
            }
        );
    };

    return (
        <form onSubmit={handleSubmit} className="space-y-6">
            <Card className="rounded-2xl border-border/80 shadow-xs">
                <CardHeader className="pb-4 border-b border-border/60">
                    <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
                        <div>
                            <CardTitle className="text-lg font-bold flex items-center gap-2">
                                <Briefcase className="h-5 w-5" />
                                {t('onboarding.step4.title', 'Employment Types & Work Arrangements')}
                            </CardTitle>
                            <CardDescription className="text-xs mt-1">
                                {t(
                                    'onboarding.step4.subtitle',
                                    'Standard contract types used across hiring requisitions, job postings, and employee contracts.'
                                )}
                            </CardDescription>
                        </div>

                        <div className="flex flex-wrap items-center gap-1.5">
                            <Button type="button" variant="outline" size="sm" onClick={selectRecommended} className="h-8 text-xs">
                                {t('onboarding.resetRecommended', 'Recommended')}
                            </Button>
                            <Button type="button" variant="outline" size="sm" onClick={selectAllPresets} className="h-8 text-xs">
                                {t('onboarding.selectAll', 'Select All')}
                            </Button>
                            <Button
                                type="button"
                                variant="ghost"
                                size="sm"
                                onClick={() => setTypes([])}
                                className="h-8 text-xs"
                            >
                                {t('onboarding.clearAll', 'Clear')}
                            </Button>
                        </div>
                    </div>
                </CardHeader>

                <CardContent className="pt-5 space-y-5">
                    <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3">
                        {presets.employment_types.map((preset) => {
                            const active = isSelected(preset.name);
                            return (
                                <button
                                    key={preset.name}
                                    type="button"
                                    onClick={() => togglePreset(preset)}
                                    className={cn(
                                        'flex items-start gap-3 p-3.5 rounded-xl border text-left rtl:text-right transition-all cursor-pointer',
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
                                            {preset.recommended && (
                                                <span
                                                    className={cn(
                                                        'text-[9px] px-1.5 py-0 rounded font-semibold uppercase',
                                                        active
                                                            ? 'bg-primary-foreground/20 text-primary-foreground'
                                                            : 'bg-secondary text-muted-foreground'
                                                    )}
                                                >
                                                    Standard
                                                </span>
                                            )}
                                        </div>
                                        <p
                                            className={cn(
                                                'text-[11px] line-clamp-2 mt-1 leading-relaxed',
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

                    {/* Add Custom Type */}
                    <div className="pt-3 border-t border-border/60 space-y-2">
                        <Label className="text-xs font-semibold">
                            {t('onboarding.step4.addCustom', 'Add Custom Employment Type')}
                        </Label>
                        <div className="flex flex-col sm:flex-row gap-2">
                            <Input
                                value={customName}
                                onChange={(e) => setCustomName(e.target.value)}
                                onKeyDown={(e) => {
                                    if (e.key === 'Enter') {
                                        e.preventDefault();
                                        addCustomType();
                                    }
                                }}
                                placeholder={t('onboarding.step4.customNamePlaceholder', 'e.g. Seasonal / Shift-Based')}
                                className="h-10 sm:w-64"
                            />
                            <Input
                                value={customDesc}
                                onChange={(e) => setCustomDesc(e.target.value)}
                                onKeyDown={(e) => {
                                    if (e.key === 'Enter') {
                                        e.preventDefault();
                                        addCustomType();
                                    }
                                }}
                                placeholder={t('onboarding.step4.customDescPlaceholder', 'Optional description...')}
                                className="h-10 flex-1"
                            />
                            <Button
                                type="button"
                                variant="secondary"
                                onClick={addCustomType}
                                disabled={!customName.trim()}
                                className="h-10 gap-1.5 shrink-0"
                            >
                                <Plus className="h-4 w-4" />
                                <span>{t('common.add', 'Add')}</span>
                            </Button>
                        </div>
                    </div>
                </CardContent>
            </Card>

            {/* Selected Types Editable Summary */}
            <Card className="rounded-2xl border-border/80 shadow-xs">
                <CardHeader className="pb-3 border-b border-border/60">
                    <div className="flex items-center justify-between">
                        <CardTitle className="text-sm font-bold">
                            {t('onboarding.step4.selectedHeading', 'Active Employment Types')}
                        </CardTitle>
                        <Badge variant="outline" className="text-xs font-mono">
                            {types.length} {t('onboarding.selected', 'selected')}
                        </Badge>
                    </div>
                </CardHeader>
                <CardContent className="p-4">
                    {types.length === 0 ? (
                        <p className="text-xs text-muted-foreground text-center py-6">
                            {t('onboarding.step4.emptyWarning', 'Select at least one employment type to continue.')}
                        </p>
                    ) : (
                        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                            {types.map((item, idx) => (
                                <div
                                    key={idx}
                                    className="p-3 rounded-xl border border-border/80 bg-muted/20 space-y-2"
                                >
                                    <div className="flex items-center gap-2">
                                        <Input
                                            value={item.name}
                                            onChange={(e) => updateType(idx, { name: e.target.value })}
                                            className="h-8 text-xs font-bold bg-background"
                                        />
                                        <Button
                                            type="button"
                                            variant="ghost"
                                            size="icon"
                                            onClick={() => removeType(idx)}
                                            className="h-8 w-8 shrink-0 text-muted-foreground hover:text-destructive"
                                        >
                                            <Trash2 className="h-3.5 w-3.5" />
                                        </Button>
                                    </div>
                                    <Input
                                        value={item.description}
                                        onChange={(e) => updateType(idx, { description: e.target.value })}
                                        className="h-8 text-xs bg-background text-muted-foreground focus:text-foreground"
                                    />
                                </div>
                            ))}
                        </div>
                    )}
                    <InputError message={errors.employment_types} />
                </CardContent>
            </Card>

            {/* Bottom Navigation */}
            <div className="sticky bottom-0 z-20 -mx-4 sm:mx-0 px-4 py-3.5 sm:p-4 bg-background/95 sm:bg-card/95 backdrop-blur-md border-t sm:border border-border/80 sm:rounded-2xl flex items-center justify-between gap-3 shadow-xs">
                <Button type="button" variant="outline" onClick={onBack} className="gap-2 h-10">
                    <ArrowLeft className={cn('h-4 w-4', isRTL && 'rotate-180')} />
                    <span>{t('common.back', 'Back')}</span>
                </Button>

                <div className="text-xs text-muted-foreground hidden sm:block">
                    {types.length} {t('onboarding.step4.typesReady', 'employment types selected')}
                </div>

                <Button
                    type="submit"
                    disabled={processing || types.length === 0}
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
