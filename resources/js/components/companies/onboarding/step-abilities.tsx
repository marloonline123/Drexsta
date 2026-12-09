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
import { type OnboardingAbilityItem } from '@/types/onboarding';
import {
    ArrowLeft,
    ArrowRight,
    KeyRound,
    Plus,
    RotateCcw,
    Trash2,
} from 'lucide-react';

interface StepAbilitiesProps {
    company: Company;
    savedAbilities: OnboardingAbilityItem[];
    onBack: () => void;
}

const DEFAULT_ABILITIES: OnboardingAbilityItem[] = [
    { id: null, key: 'department_head', label: 'Department Head', description: 'Can approve department-related actions' },
    { id: null, key: 'hr_manager', label: 'HR Manager', description: 'Can approve HR-related actions' },
    { id: null, key: 'finance_approver', label: 'Finance Approver', description: 'Can approve financial actions' },
    { id: null, key: 'ceo', label: 'CEO', description: 'Can approve high-level actions' },
    { id: null, key: 'team_lead', label: 'Team Lead', description: 'Can approve team-related actions' },
    { id: null, key: 'hiring_manager', label: 'Hiring Manager', description: 'Can approve hiring related actions' },
    { id: null, key: 'recruiter', label: 'Recruiter', description: 'Can approve recruiting related actions' },
];

function toSnakeKey(value: string): string {
    return value
        .trim()
        .toLowerCase()
        .replace(/[^a-z0-9]+/g, '_')
        .replace(/^_+|_+$/g, '');
}

export default function StepAbilities({
    company,
    savedAbilities,
    onBack,
}: StepAbilitiesProps) {
    const { t, isRTL } = useLanguage();

    const initialAbilities = React.useMemo<OnboardingAbilityItem[]>(() => {
        if (savedAbilities.length > 0) {
            return savedAbilities.map((a) => ({
                id: a.id ?? null,
                key: a.key,
                label: a.label,
                description: a.description ?? '',
            }));
        }
        return DEFAULT_ABILITIES.map((a) => ({ ...a }));
    }, [savedAbilities]);

    const [abilities, setAbilities] = React.useState<OnboardingAbilityItem[]>(initialAbilities);
    const [customLabel, setCustomLabel] = React.useState('');
    const [customKey, setCustomKey] = React.useState('');
    const [customDesc, setCustomDesc] = React.useState('');
    const [processing, setProcessing] = React.useState(false);
    const [errors, setErrors] = React.useState<Record<string, string>>({});

    const updateAbility = (idx: number, patch: Partial<OnboardingAbilityItem>) => {
        setAbilities((prev) => prev.map((item, i) => (i === idx ? { ...item, ...patch } : item)));
    };

    const removeAbility = (idx: number) => {
        setAbilities((prev) => prev.filter((_, i) => i !== idx));
    };

    const handleAddCustom = () => {
        const label = customLabel.trim();
        const key = toSnakeKey(customKey || customLabel);
        if (!label || !key) return;

        if (abilities.some((a) => a.key.toLowerCase() === key.toLowerCase())) {
            setCustomLabel('');
            setCustomKey('');
            setCustomDesc('');
            return;
        }

        setAbilities((prev) => [
            ...prev,
            {
                id: null,
                key,
                label,
                description: customDesc.trim(),
            },
        ]);
        setCustomLabel('');
        setCustomKey('');
        setCustomDesc('');
    };

    const resetDefaults = () => {
        setAbilities(DEFAULT_ABILITIES.map((a) => ({ ...a })));
    };

    const handleSubmit = (e: React.FormEvent) => {
        e.preventDefault();
        if (abilities.length === 0) return;

        setProcessing(true);
        setErrors({});

        router.put(
            route('companies.onboarding.save-abilities', company.slug),
            { abilities },
            {
                preserveScroll: true,
                onError: (err) => setErrors(err),
                onFinish: () => setProcessing(false),
            }
        );
    };

    return (
        <form onSubmit={handleSubmit} className="space-y-6">
            <Card className="border-border/80 shadow-xs">
                <CardHeader className="pb-4">
                    <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                        <div>
                            <CardTitle className="text-lg font-bold flex items-center gap-2">
                                <KeyRound className="h-5 w-5 text-primary" />
                                {t('onboarding.stepAbilities.title', 'Approval Abilities')}
                            </CardTitle>
                            <CardDescription>
                                {t(
                                    'onboarding.stepAbilities.subtitle',
                                    'Define the approver capabilities used in your company approval workflows.'
                                )}
                            </CardDescription>
                        </div>

                        <Button
                            type="button"
                            variant="outline"
                            size="sm"
                            onClick={resetDefaults}
                            className="h-8 gap-1.5 text-xs shrink-0"
                        >
                            <RotateCcw className="h-3.5 w-3.5" />
                            {t('onboarding.resetRecommended', 'Recommended')}
                        </Button>
                    </div>
                </CardHeader>

                <CardContent className="space-y-5">
                    {/* Add Custom Ability */}
                    <div className="p-3.5 rounded-xl border border-dashed border-border bg-muted/20 space-y-3">
                        <Label className="text-xs font-bold uppercase tracking-wider text-muted-foreground">
                            {t('onboarding.stepAbilities.addCustom', 'Add Custom Ability')}
                        </Label>
                        <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5">
                            <Input
                                value={customLabel}
                                onChange={(e) => {
                                    setCustomLabel(e.target.value);
                                    if (!customKey) {
                                        // live preview only via placeholder
                                    }
                                }}
                                placeholder={t('onboarding.stepAbilities.labelPlaceholder', 'e.g. Legal Reviewer')}
                                className="h-9 text-sm bg-background"
                            />
                            <Input
                                value={customKey}
                                onChange={(e) => setCustomKey(e.target.value)}
                                placeholder={
                                    customLabel
                                        ? toSnakeKey(customLabel)
                                        : t('onboarding.stepAbilities.keyPlaceholder', 'e.g. legal_reviewer')
                                }
                                className="h-9 text-sm font-mono bg-background"
                            />
                            <div className="flex gap-2">
                                <Input
                                    value={customDesc}
                                    onChange={(e) => setCustomDesc(e.target.value)}
                                    placeholder={t('onboarding.stepAbilities.descPlaceholder', 'Optional description...')}
                                    className="h-9 text-sm bg-background"
                                />
                                <Button
                                    type="button"
                                    variant="secondary"
                                    size="sm"
                                    onClick={handleAddCustom}
                                    disabled={!customLabel.trim()}
                                    className="h-9 px-3 shrink-0 gap-1"
                                >
                                    <Plus className="h-4 w-4" />
                                    <span>{t('common.add', 'Add')}</span>
                                </Button>
                            </div>
                        </div>
                    </div>

                    {/* Configured Abilities */}
                    {abilities.length === 0 ? (
                        <div className="text-center py-8 text-sm text-muted-foreground">
                            {t(
                                'onboarding.stepAbilities.emptyWarning',
                                'Add at least one approval ability to continue.'
                            )}
                        </div>
                    ) : (
                        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                            {abilities.map((item, idx) => (
                                <div
                                    key={idx}
                                    className="p-3.5 rounded-xl border border-border/80 bg-muted/20 space-y-2.5"
                                >
                                    <div className="flex items-center justify-between gap-2">
                                        <Badge variant="secondary" className="font-mono text-[11px]">
                                            {item.key}
                                        </Badge>
                                        <Button
                                            type="button"
                                            variant="ghost"
                                            size="icon"
                                            onClick={() => removeAbility(idx)}
                                            className="h-7 w-7 text-muted-foreground hover:text-destructive"
                                        >
                                            <Trash2 className="h-3.5 w-3.5" />
                                        </Button>
                                    </div>

                                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                                        <Input
                                            value={item.label}
                                            onChange={(e) => updateAbility(idx, { label: e.target.value })}
                                            placeholder={t('onboarding.stepAbilities.labelField', 'Label')}
                                            className="h-8 text-xs font-bold bg-background"
                                        />
                                        <Input
                                            value={item.key}
                                            onChange={(e) => updateAbility(idx, { key: toSnakeKey(e.target.value) })}
                                            placeholder={t('onboarding.stepAbilities.keyField', 'Key')}
                                            className="h-8 text-xs font-mono bg-background"
                                        />
                                    </div>

                                    <Input
                                        value={item.description}
                                        onChange={(e) => updateAbility(idx, { description: e.target.value })}
                                        placeholder={t('onboarding.stepAbilities.descPlaceholder', 'Description...')}
                                        className="h-8 text-xs bg-background text-muted-foreground focus:text-foreground"
                                    />
                                </div>
                            ))}
                        </div>
                    )}
                    <InputError message={errors.abilities} />
                </CardContent>
            </Card>

            {/* Bottom Navigation */}
            <div className="sticky bottom-0 z-20 -mx-4 sm:mx-0 px-4 py-3.5 sm:p-4 bg-background/95 sm:bg-card/95 backdrop-blur-md border-t sm:border border-border/80 sm:rounded-2xl flex items-center justify-between gap-3 shadow-xs">
                <Button type="button" variant="outline" onClick={onBack} className="gap-2 h-10">
                    <ArrowLeft className={cn('h-4 w-4', isRTL && 'rotate-180')} />
                    <span>{t('common.back', 'Back')}</span>
                </Button>

                <div className="text-xs text-muted-foreground hidden sm:block">
                    {abilities.length} {t('onboarding.abilitiesLabel', 'abilities')}
                </div>

                <Button
                    type="submit"
                    disabled={processing || abilities.length === 0}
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
