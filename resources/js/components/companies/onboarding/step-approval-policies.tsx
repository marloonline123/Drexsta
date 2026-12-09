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
    type OnboardingAbilityItem,
    type OnboardingApprovalPolicyItem,
} from '@/types/onboarding';
import {
    ArrowDown,
    ArrowLeft,
    ArrowRight,
    ArrowUp,
    GitBranch,
    Plus,
    RotateCcw,
    Trash2,
    X,
} from 'lucide-react';

interface StepApprovalPoliciesProps {
    company: Company;
    savedApprovalPolicies: OnboardingApprovalPolicyItem[];
    savedAbilities: OnboardingAbilityItem[];
    onBack: () => void;
}

const DEFAULT_POLICIES: OnboardingApprovalPolicyItem[] = [
    { id: null, action: 'offer_approval', steps: ['department_head', 'hr_manager', 'finance_approver'] },
    { id: null, action: 'job_requisition_approval', steps: ['department_head', 'hr_manager', 'finance_approver'] },
    { id: null, action: 'job_posting_approval', steps: ['department_head', 'hr_manager', 'finance_approver'] },
    { id: null, action: 'leave_approval', steps: ['team_lead', 'department_head'] },
    { id: null, action: 'expense_approval', steps: ['department_head', 'finance_approver'] },
    { id: null, action: 'contract_approval', steps: ['hr_manager', 'finance_approver', 'ceo'] },
    { id: null, action: 'promotion_approval', steps: ['department_head', 'hr_manager'] },
];

function formatActionLabel(action: string): string {
    return action
        .split('_')
        .filter(Boolean)
        .map((w) => w.charAt(0).toUpperCase() + w.slice(1))
        .join(' ');
}

function toSnakeAction(value: string): string {
    return value
        .trim()
        .toLowerCase()
        .replace(/[^a-z0-9]+/g, '_')
        .replace(/^_+|_+$/g, '');
}

export default function StepApprovalPolicies({
    company,
    savedApprovalPolicies,
    savedAbilities,
    onBack,
}: StepApprovalPoliciesProps) {
    const { t, isRTL } = useLanguage();

    const abilityLabelMap = React.useMemo(() => {
        const map = new Map<string, string>();
        savedAbilities.forEach((a) => map.set(a.key, a.label));
        return map;
    }, [savedAbilities]);

    const initialPolicies = React.useMemo<OnboardingApprovalPolicyItem[]>(() => {
        if (savedApprovalPolicies.length > 0) {
            return savedApprovalPolicies.map((p) => ({
                id: p.id ?? null,
                action: p.action,
                steps: [...(p.steps ?? [])],
            }));
        }
        return DEFAULT_POLICIES.map((p) => ({ ...p, steps: [...p.steps] }));
    }, [savedApprovalPolicies]);

    const [policies, setPolicies] = React.useState<OnboardingApprovalPolicyItem[]>(initialPolicies);
    const [customAction, setCustomAction] = React.useState('');
    const [processing, setProcessing] = React.useState(false);
    const [errors, setErrors] = React.useState<Record<string, string>>({});

    const addStepToPolicy = (policyIdx: number, abilityKey: string) => {
        if (!abilityKey) return;
        setPolicies((prev) =>
            prev.map((policy, idx) => {
                if (idx !== policyIdx) return policy;
                if (policy.steps.includes(abilityKey)) return policy;
                return { ...policy, steps: [...policy.steps, abilityKey] };
            })
        );
    };

    const removeStepFromPolicy = (policyIdx: number, stepIdx: number) => {
        setPolicies((prev) =>
            prev.map((policy, idx) => {
                if (idx !== policyIdx) return policy;
                return { ...policy, steps: policy.steps.filter((_, sIdx) => sIdx !== stepIdx) };
            })
        );
    };

    const moveStep = (policyIdx: number, stepIdx: number, direction: -1 | 1) => {
        setPolicies((prev) =>
            prev.map((policy, idx) => {
                if (idx !== policyIdx) return policy;
                const targetIdx = stepIdx + direction;
                if (targetIdx < 0 || targetIdx >= policy.steps.length) return policy;
                const nextSteps = [...policy.steps];
                [nextSteps[stepIdx], nextSteps[targetIdx]] = [nextSteps[targetIdx], nextSteps[stepIdx]];
                return { ...policy, steps: nextSteps };
            })
        );
    };

    const removePolicy = (policyIdx: number) => {
        setPolicies((prev) => prev.filter((_, idx) => idx !== policyIdx));
    };

    const handleAddCustomPolicy = () => {
        const action = toSnakeAction(customAction);
        if (!action) return;
        if (policies.some((p) => p.action.toLowerCase() === action.toLowerCase())) {
            setCustomAction('');
            return;
        }
        const defaultStep = savedAbilities[0]?.key ?? 'department_head';
        setPolicies((prev) => [
            ...prev,
            {
                id: null,
                action,
                steps: [defaultStep],
            },
        ]);
        setCustomAction('');
    };

    const resetDefaults = () => {
        setPolicies(DEFAULT_POLICIES.map((p) => ({ ...p, steps: [...p.steps] })));
    };

    const hasInvalidPolicy = policies.some((p) => p.steps.length === 0);

    const handleSubmit = (e: React.FormEvent) => {
        e.preventDefault();
        if (policies.length === 0 || hasInvalidPolicy) return;

        setProcessing(true);
        setErrors({});

        router.put(
            route('companies.onboarding.save-approval-policies', company.slug),
            { policies },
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
                                <GitBranch className="h-5 w-5 text-primary" />
                                {t('onboarding.stepApprovalPolicies.title', 'Approval Policies')}
                            </CardTitle>
                            <CardDescription>
                                {t(
                                    'onboarding.stepApprovalPolicies.subtitle',
                                    'Configure the sequential approval chain for each business action using your approval abilities.'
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
                    {/* Add Custom Policy */}
                    <div className="p-3.5 rounded-xl border border-dashed border-border bg-muted/20 space-y-2.5">
                        <Label className="text-xs font-bold uppercase tracking-wider text-muted-foreground">
                            {t('onboarding.stepApprovalPolicies.addCustom', 'Add Custom Policy')}
                        </Label>
                        <div className="flex gap-2">
                            <Input
                                value={customAction}
                                onChange={(e) => setCustomAction(e.target.value)}
                                placeholder={t(
                                    'onboarding.stepApprovalPolicies.actionPlaceholder',
                                    'e.g. bonus_approval'
                                )}
                                className="h-9 text-sm font-mono bg-background"
                            />
                            <Button
                                type="button"
                                variant="secondary"
                                size="sm"
                                onClick={handleAddCustomPolicy}
                                disabled={!toSnakeAction(customAction)}
                                className="h-9 px-3 shrink-0 gap-1"
                            >
                                <Plus className="h-4 w-4" />
                                <span>{t('common.add', 'Add')}</span>
                            </Button>
                        </div>
                    </div>

                    {/* Policy Cards */}
                    {policies.length === 0 ? (
                        <div className="text-center py-8 text-sm text-muted-foreground">
                            {t(
                                'onboarding.stepApprovalPolicies.emptyWarning',
                                'Add at least one approval policy to continue.'
                            )}
                        </div>
                    ) : (
                        <div className="space-y-3">
                            {policies.map((policy, policyIdx) => {
                                const availableAbilities = savedAbilities.filter(
                                    (a) => !policy.steps.includes(a.key)
                                );

                                return (
                                    <div
                                        key={policyIdx}
                                        className="p-4 rounded-xl border border-border/80 bg-muted/20 space-y-3"
                                    >
                                        <div className="flex items-center justify-between gap-2">
                                            <div className="flex items-center gap-2 min-w-0">
                                                <span className="text-sm font-bold text-foreground truncate">
                                                    {formatActionLabel(policy.action)}
                                                </span>
                                                <Badge variant="secondary" className="font-mono text-[11px] shrink-0">
                                                    {policy.action}
                                                </Badge>
                                            </div>
                                            <Button
                                                type="button"
                                                variant="ghost"
                                                size="icon"
                                                onClick={() => removePolicy(policyIdx)}
                                                className="h-7 w-7 text-muted-foreground hover:text-destructive shrink-0"
                                            >
                                                <Trash2 className="h-3.5 w-3.5" />
                                            </Button>
                                        </div>

                                        {/* Ordered Steps Chain */}
                                        <div className="flex flex-wrap items-center gap-2">
                                            {policy.steps.map((stepKey, stepIdx) => (
                                                <div
                                                    key={`${stepKey}-${stepIdx}`}
                                                    className="inline-flex items-center gap-1 rounded-lg border border-border bg-background px-2.5 py-1 text-xs shadow-2xs"
                                                >
                                                    <span className="font-bold text-primary mr-0.5">
                                                        {stepIdx + 1}.
                                                    </span>
                                                    <span className="font-medium text-foreground">
                                                        {abilityLabelMap.get(stepKey) ?? formatActionLabel(stepKey)}
                                                    </span>
                                                    <div className="inline-flex items-center gap-0.5 ml-1">
                                                        <button
                                                            type="button"
                                                            onClick={() => moveStep(policyIdx, stepIdx, -1)}
                                                            disabled={stepIdx === 0}
                                                            className="p-0.5 text-muted-foreground hover:text-foreground disabled:opacity-30"
                                                            title="Move earlier"
                                                        >
                                                            <ArrowUp className="h-3 w-3" />
                                                        </button>
                                                        <button
                                                            type="button"
                                                            onClick={() => moveStep(policyIdx, stepIdx, 1)}
                                                            disabled={stepIdx === policy.steps.length - 1}
                                                            className="p-0.5 text-muted-foreground hover:text-foreground disabled:opacity-30"
                                                            title="Move later"
                                                        >
                                                            <ArrowDown className="h-3 w-3" />
                                                        </button>
                                                        <button
                                                            type="button"
                                                            onClick={() => removeStepFromPolicy(policyIdx, stepIdx)}
                                                            className="p-0.5 text-muted-foreground hover:text-destructive"
                                                            title="Remove step"
                                                        >
                                                            <X className="h-3 w-3" />
                                                        </button>
                                                    </div>
                                                </div>
                                            ))}

                                            {availableAbilities.length > 0 && (
                                                <select
                                                    value=""
                                                    onChange={(e) => addStepToPolicy(policyIdx, e.target.value)}
                                                    className="h-8 rounded-lg border border-dashed border-border bg-background px-2.5 text-xs text-muted-foreground focus:outline-none focus:ring-1 focus:ring-ring"
                                                >
                                                    <option value="">
                                                        + {t('onboarding.stepApprovalPolicies.addApprover', 'Add approver')}
                                                    </option>
                                                    {availableAbilities.map((ab) => (
                                                        <option key={ab.key} value={ab.key}>
                                                            {ab.label} ({ab.key})
                                                        </option>
                                                    ))}
                                                </select>
                                            )}
                                        </div>

                                        {policy.steps.length === 0 && (
                                            <p className="text-xs text-destructive">
                                                {t(
                                                    'onboarding.stepApprovalPolicies.stepRequired',
                                                    'At least one approver step is required for this policy.'
                                                )}
                                            </p>
                                        )}
                                    </div>
                                );
                            })}
                        </div>
                    )}
                    <InputError message={errors.policies} />
                </CardContent>
            </Card>

            {/* Bottom Navigation */}
            <div className="sticky bottom-0 z-20 -mx-4 sm:mx-0 px-4 py-3.5 sm:p-4 bg-background/95 sm:bg-card/95 backdrop-blur-md border-t sm:border border-border/80 sm:rounded-2xl flex items-center justify-between gap-3 shadow-xs">
                <Button type="button" variant="outline" onClick={onBack} className="gap-2 h-10">
                    <ArrowLeft className={cn('h-4 w-4', isRTL && 'rotate-180')} />
                    <span>{t('common.back', 'Back')}</span>
                </Button>

                <div className="text-xs text-muted-foreground hidden sm:block">
                    {policies.length} {t('onboarding.policiesLabel', 'policies')}
                </div>

                <Button
                    type="submit"
                    disabled={processing || policies.length === 0 || hasInvalidPolicy}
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
