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
    type OnboardingJobTitleItem,
    type OnboardingJobTitlePreset,
    type OnboardingPresets,
} from '@/types/onboarding';
import {
    ArrowLeft,
    ArrowRight,
    BadgeCheck,
    Check,
    Plus,
    Search,
    Sparkles,
    Trash2,
} from 'lucide-react';

interface StepJobTitlesProps {
    company: Company;
    savedJobTitles: OnboardingJobTitleItem[];
    savedDepartments: OnboardingDepartmentItem[];
    presets: OnboardingPresets;
    onBack: () => void;
}

export default function StepJobTitles({
    company,
    savedJobTitles,
    savedDepartments,
    presets,
    onBack,
}: StepJobTitlesProps) {
    const { t, isRTL } = useLanguage();

    const industryKey = React.useMemo(() => {
        const lower = (company.industry || '').toLowerCase();
        const found = presets.industries.find(
            (ind) => ind.name.toLowerCase() === lower || ind.key.toLowerCase() === lower
        );
        return found?.key ?? 'general';
    }, [company.industry, presets.industries]);

    const selectedDeptNamesLower = React.useMemo(
        () => new Set(savedDepartments.map((d) => d.name.toLowerCase())),
        [savedDepartments]
    );

    // Filter presets relevant to either universal or this company's industry
    const relevantPresets = React.useMemo<OnboardingJobTitlePreset[]>(() => {
        return presets.job_titles.filter((item) => {
            if (!item.industries || item.industries.length === 0) return true;
            return item.industries.includes(industryKey);
        });
    }, [presets.job_titles, industryKey]);

    const getRecommendedForSelectedDepts = React.useCallback(() => {
        return relevantPresets.filter((item) => {
            if (item.is_executive) return true;
            if (!item.recommended) return false;
            if (selectedDeptNamesLower.size === 0) return true;
            return selectedDeptNamesLower.has(item.department.toLowerCase());
        });
    }, [relevantPresets, selectedDeptNamesLower]);

    const initialTitles = React.useMemo<OnboardingJobTitleItem[]>(() => {
        if (savedJobTitles.length > 0) {
            return savedJobTitles.map((j) => ({ ...j }));
        }
        return getRecommendedForSelectedDepts().map((p) => ({
            id: null,
            title: p.title,
            description: p.description,
        }));
    }, [savedJobTitles, getRecommendedForSelectedDepts]);

    const [titles, setTitles] = React.useState<OnboardingJobTitleItem[]>(initialTitles);
    const [activeDeptFilter, setActiveDeptFilter] = React.useState<string>('matched');
    const [searchQuery, setSearchQuery] = React.useState('');
    const [customTitle, setCustomTitle] = React.useState('');
    const [customDesc, setCustomDesc] = React.useState('');
    const [processing, setProcessing] = React.useState(false);
    const [errors, setErrors] = React.useState<Record<string, string>>({});

    const isSelected = (title: string) =>
        titles.some((j) => j.title.toLowerCase() === title.toLowerCase());

    const togglePreset = (preset: OnboardingJobTitlePreset) => {
        if (isSelected(preset.title)) {
            setTitles((prev) =>
                prev.filter((j) => j.title.toLowerCase() !== preset.title.toLowerCase())
            );
        } else {
            setTitles((prev) => [
                ...prev,
                {
                    id: null,
                    title: preset.title,
                    description: preset.description,
                },
            ]);
        }
    };

    const departmentCategories = React.useMemo(() => {
        const set = new Set<string>();
        relevantPresets.forEach((item) => set.add(item.department));
        return Array.from(set);
    }, [relevantPresets]);

    const visiblePresets = React.useMemo(() => {
        const q = searchQuery.trim().toLowerCase();
        return relevantPresets.filter((item) => {
            if (q && !item.title.toLowerCase().includes(q) && !item.department.toLowerCase().includes(q)) {
                return false;
            }
            if (activeDeptFilter === 'all') return true;
            if (activeDeptFilter === 'matched') {
                if (selectedDeptNamesLower.size === 0) return true;
                return item.is_executive || selectedDeptNamesLower.has(item.department.toLowerCase());
            }
            return item.department === activeDeptFilter;
        });
    }, [relevantPresets, searchQuery, activeDeptFilter, selectedDeptNamesLower]);

    const applyRecommendedForDepts = () => {
        setTitles(
            getRecommendedForSelectedDepts().map((p) => ({
                id: null,
                title: p.title,
                description: p.description,
            }))
        );
    };

    const addCustomTitle = () => {
        const trimmed = customTitle.trim();
        if (!trimmed || isSelected(trimmed)) {
            setCustomTitle('');
            setCustomDesc('');
            return;
        }
        const matched = presets.job_titles.find(
            (p) => p.title.toLowerCase() === trimmed.toLowerCase()
        );
        setTitles((prev) => [
            ...prev,
            {
                id: null,
                title: trimmed,
                description:
                    customDesc.trim() ||
                    matched?.description ||
                    `Responsible for ${trimmed} duties and deliverables.`,
            },
        ]);
        setCustomTitle('');
        setCustomDesc('');
    };

    const updateTitle = (index: number, patch: Partial<OnboardingJobTitleItem>) => {
        setTitles((prev) => prev.map((item, idx) => (idx === index ? { ...item, ...patch } : item)));
    };

    const removeTitle = (index: number) => {
        setTitles((prev) => prev.filter((_, idx) => idx !== index));
    };

    const handleSubmit = (e: React.FormEvent) => {
        e.preventDefault();
        setProcessing(true);
        setErrors({});

        router.put(
            route('companies.onboarding.save-job-titles', { company: company.slug }),
            { job_titles: titles },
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
                <CardHeader className="pb-4 border-b border-border/60 space-y-3">
                    <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
                        <div>
                            <CardTitle className="text-lg font-bold flex items-center gap-2">
                                <BadgeCheck className="h-5 w-5" />
                                {t('onboarding.step5.title', 'Job Titles & Designations')}
                            </CardTitle>
                            <CardDescription className="text-xs mt-1">
                                {t(
                                    'onboarding.step5.subtitle',
                                    'Suggestions are automatically matched to your selected departments and industry.'
                                )}
                            </CardDescription>
                        </div>

                        <div className="flex flex-wrap items-center gap-1.5">
                            <Button
                                type="button"
                                variant="outline"
                                size="sm"
                                onClick={applyRecommendedForDepts}
                                className="h-8 text-xs gap-1.5"
                            >
                                <Sparkles className="h-3.5 w-3.5" />
                                <span>{t('onboarding.step5.matchDepts', 'Match My Departments')}</span>
                            </Button>
                            <Button
                                type="button"
                                variant="ghost"
                                size="sm"
                                onClick={() => setTitles([])}
                                className="h-8 text-xs"
                            >
                                {t('onboarding.clearAll', 'Clear')}
                            </Button>
                        </div>
                    </div>

                    {/* Filter tabs + Search */}
                    <div className="flex flex-col md:flex-row md:items-center gap-2.5">
                        <div className="flex items-center gap-1.5 overflow-x-auto pb-1 md:pb-0 flex-1">
                            <button
                                type="button"
                                onClick={() => setActiveDeptFilter('matched')}
                                className={cn(
                                    'px-3 py-1 rounded-lg text-xs font-medium whitespace-nowrap border transition-colors cursor-pointer',
                                    activeDeptFilter === 'matched'
                                        ? 'bg-primary text-primary-foreground border-primary'
                                        : 'bg-muted/40 hover:bg-muted text-foreground border-border/70'
                                )}
                            >
                                {t('onboarding.step5.forYourDepts', 'For Selected Departments')}
                            </button>
                            <button
                                type="button"
                                onClick={() => setActiveDeptFilter('all')}
                                className={cn(
                                    'px-3 py-1 rounded-lg text-xs font-medium whitespace-nowrap border transition-colors cursor-pointer',
                                    activeDeptFilter === 'all'
                                        ? 'bg-primary text-primary-foreground border-primary'
                                        : 'bg-muted/40 hover:bg-muted text-foreground border-border/70'
                                )}
                            >
                                {t('onboarding.allCatalog', 'All Suggestions')}
                            </button>
                            {departmentCategories.map((deptName) => (
                                <button
                                    key={deptName}
                                    type="button"
                                    onClick={() => setActiveDeptFilter(deptName)}
                                    className={cn(
                                        'px-2.5 py-1 rounded-lg text-xs font-medium whitespace-nowrap border transition-colors cursor-pointer',
                                        activeDeptFilter === deptName
                                            ? 'bg-secondary text-foreground border-foreground/30 font-semibold'
                                            : 'bg-background hover:bg-muted/60 text-muted-foreground border-border/60'
                                    )}
                                >
                                    {deptName}
                                </button>
                            ))}
                        </div>

                        <div className="relative md:w-64 shrink-0">
                            <Search className="absolute left-3 rtl:left-auto rtl:right-3 top-1/2 -translate-y-1/2 h-3.5 w-3.5 text-muted-foreground" />
                            <Input
                                value={searchQuery}
                                onChange={(e) => setSearchQuery(e.target.value)}
                                placeholder={t('onboarding.step5.searchPlaceholder', 'Search titles...')}
                                className="h-8.5 pl-8 rtl:pl-3 rtl:pr-8 text-xs bg-muted/30"
                            />
                        </div>
                    </div>
                </CardHeader>

                <CardContent className="pt-5 space-y-5">
                    <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2.5">
                        {visiblePresets.map((preset) => {
                            const active = isSelected(preset.title);
                            return (
                                <button
                                    key={preset.title}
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
                                        <p className="text-xs font-bold truncate">{preset.title}</p>
                                        <p
                                            className={cn(
                                                'text-[10px] font-medium truncate mt-0.5',
                                                active ? 'text-primary-foreground/75' : 'text-muted-foreground'
                                            )}
                                        >
                                            {preset.department}
                                        </p>
                                    </div>
                                </button>
                            );
                        })}
                    </div>

                    {/* Add Custom Job Title */}
                    <div className="pt-3 border-t border-border/60 space-y-2">
                        <Label className="text-xs font-semibold">
                            {t('onboarding.step5.addCustom', 'Add Custom Job Title')}
                        </Label>
                        <div className="flex flex-col sm:flex-row gap-2">
                            <Input
                                value={customTitle}
                                onChange={(e) => setCustomTitle(e.target.value)}
                                onKeyDown={(e) => {
                                    if (e.key === 'Enter') {
                                        e.preventDefault();
                                        addCustomTitle();
                                    }
                                }}
                                placeholder={t('onboarding.step5.customPlaceholder', 'e.g. Principal Data Architect')}
                                className="h-10 sm:w-64"
                            />
                            <Input
                                value={customDesc}
                                onChange={(e) => setCustomDesc(e.target.value)}
                                onKeyDown={(e) => {
                                    if (e.key === 'Enter') {
                                        e.preventDefault();
                                        addCustomTitle();
                                    }
                                }}
                                placeholder={t('onboarding.step5.customDescPlaceholder', 'Optional role summary...')}
                                className="h-10 flex-1"
                            />
                            <Button
                                type="button"
                                variant="secondary"
                                onClick={addCustomTitle}
                                disabled={!customTitle.trim()}
                                className="h-10 gap-1.5 shrink-0"
                            >
                                <Plus className="h-4 w-4" />
                                <span>{t('common.add', 'Add')}</span>
                            </Button>
                        </div>
                    </div>
                </CardContent>
            </Card>

            {/* Selected Job Titles Review */}
            <Card className="rounded-2xl border-border/80 shadow-xs">
                <CardHeader className="pb-3 border-b border-border/60">
                    <div className="flex items-center justify-between">
                        <CardTitle className="text-sm font-bold">
                            {t('onboarding.step5.selectedHeading', 'Selected Job Titles')}
                        </CardTitle>
                        <Badge variant="outline" className="text-xs font-mono">
                            {titles.length} {t('onboarding.selected', 'selected')}
                        </Badge>
                    </div>
                </CardHeader>
                <CardContent className="p-4">
                    {titles.length === 0 ? (
                        <p className="text-xs text-muted-foreground text-center py-6">
                            {t('onboarding.step5.emptyWarning', 'Select at least one job title to continue.')}
                        </p>
                    ) : (
                        <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5 max-h-[340px] overflow-y-auto pr-1">
                            {titles.map((item, idx) => (
                                <div
                                    key={idx}
                                    className="flex items-center gap-2 p-2.5 rounded-xl border border-border/80 bg-muted/20"
                                >
                                    <Input
                                        value={item.title}
                                        onChange={(e) => updateTitle(idx, { title: e.target.value })}
                                        className="h-8 text-xs font-semibold bg-background flex-1"
                                    />
                                    <Button
                                        type="button"
                                        variant="ghost"
                                        size="icon"
                                        onClick={() => removeTitle(idx)}
                                        className="h-8 w-8 shrink-0 text-muted-foreground hover:text-destructive"
                                    >
                                        <Trash2 className="h-3.5 w-3.5" />
                                    </Button>
                                </div>
                            ))}
                        </div>
                    )}
                    <InputError message={errors.job_titles} />
                </CardContent>
            </Card>

            {/* Bottom Navigation */}
            <div className="sticky bottom-0 z-20 -mx-4 sm:mx-0 px-4 py-3.5 sm:p-4 bg-background/95 sm:bg-card/95 backdrop-blur-md border-t sm:border border-border/80 sm:rounded-2xl flex items-center justify-between gap-3 shadow-xs">
                <Button type="button" variant="outline" onClick={onBack} className="gap-2 h-10">
                    <ArrowLeft className={cn('h-4 w-4', isRTL && 'rotate-180')} />
                    <span>{t('common.back', 'Back')}</span>
                </Button>

                <div className="text-xs text-muted-foreground hidden sm:block">
                    {titles.length} {t('onboarding.step5.titlesReady', 'job titles ready')}
                </div>

                <Button
                    type="submit"
                    disabled={processing || titles.length === 0}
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
