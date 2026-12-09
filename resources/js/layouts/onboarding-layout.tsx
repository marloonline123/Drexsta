import * as React from 'react';
import { Link, router, usePage } from '@inertiajs/react';
import { AppShell } from '@/components/layout/app-shell';
import AppLogo from '@/components/app-logo';
import { LanguageToggle } from '@/components/language-toggle';
import AppearanceToggleDropdown from '@/components/appearance-dropdown';
import { UserMenuContent } from '@/components/user-menu-content';
import { Toaster } from '@/components/ui/sonner';
import { Button, buttonVariants } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { Separator } from '@/components/ui/separator';
import { Avatar, AvatarFallback, AvatarImage } from '@/components/ui/avatar';
import {
    DropdownMenu,
    DropdownMenuContent,
    DropdownMenuItem,
    DropdownMenuLabel,
    DropdownMenuSeparator,
    DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu';
import {
    Sheet,
    SheetContent,
    SheetDescription,
    SheetHeader,
    SheetTitle,
    SheetTrigger,
} from '@/components/ui/sheet';
import { useInitials } from '@/hooks/use-initials';
import { useLanguage } from '@/hooks/use-language';
import { cn } from '@/lib/utils';
import { type Auth, type PageProps } from '@/types';
import { type IncompleteCompanyDraft } from '@/types/onboarding';
import { toast } from 'sonner';
import {
    ArrowLeft,
    Building2,
    Check,
    ChevronDown,
    ListChecks,
    Lock,
    LogOut,
    Plus,
    ShieldCheck,
} from 'lucide-react';

export interface OnboardingStepMeta {
    id: number;
    title: string;
    shortTitle: string;
    description: string;
    badge?: string;
    icon: React.ComponentType<{ className?: string }>;
}

interface OnboardingLayoutProps {
    children: React.ReactNode;
    steps?: OnboardingStepMeta[];
    currentStep?: number;
    maxUnlockedStep?: number;
    onSelectStep?: (step: number) => void;
    companyName?: string | null;
    isInitialSystemOnboarding?: boolean;
    incompleteDrafts?: IncompleteCompanyDraft[];
    activeCompanySlug?: string | null;
}

export default function OnboardingLayout({
    children,
    steps = [],
    currentStep = 1,
    maxUnlockedStep = 1,
    onSelectStep,
    companyName,
    isInitialSystemOnboarding = false,
    incompleteDrafts = [],
    activeCompanySlug,
}: OnboardingLayoutProps) {
    const { flash, auth } = usePage<PageProps>().props;
    const user = (auth as Auth)?.user;
    const getInitials = useInitials();
    const { t, isRTL } = useLanguage();
    const [mobileStepsOpen, setMobileStepsOpen] = React.useState(false);

    React.useEffect(() => {
        if (flash?.success) {
            toast.success(flash.success);
        }
        if (flash?.error) {
            toast.error(flash.error);
        }
    }, [flash?.error, flash?.success]);

    const activeStepMeta = steps.find((s) => s.id === currentStep);
    const progressPercent = steps.length > 0 ? Math.round((currentStep / steps.length) * 100) : 0;

    return (
        <AppShell variant="header">
            {/* Top Navbar ONLY — Sidebar intentionally hidden */}
            <header className="sticky top-0 z-40 flex h-16 shrink-0 items-center justify-between gap-3 border-b border-border/80 bg-background/90 px-4 sm:px-6 lg:px-8 backdrop-blur-md">
                {/* Left: Brand & Setup Context */}
                <div className="flex items-center gap-3 min-w-0">
                    <div className="shrink-0">
                        <AppLogo />
                    </div>

                    <Separator orientation="vertical" className="h-5 hidden sm:block bg-border/80" />

                    <div className="hidden sm:flex items-center gap-2 min-w-0">
                        <Badge
                            variant="secondary"
                            className="text-[11px] font-semibold px-2.5 py-0.5 rounded-md border border-border/70 shrink-0"
                        >
                            {t('onboarding.badge', 'Company Onboarding')}
                        </Badge>

                        {companyName && (
                            <span className="hidden md:inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-md bg-muted/70 text-xs font-semibold text-foreground border border-border/60 max-w-[200px] truncate">
                                <Building2 className="h-3.5 w-3.5 text-muted-foreground shrink-0" />
                                <span className="truncate">{companyName}</span>
                            </span>
                        )}
                    </div>
                </div>

                {/* Right: Draft Switcher, Save Status, Exit, Language, Theme, Profile */}
                <div className="flex items-center gap-1.5 sm:gap-2 shrink-0">
                    {/* Auto-save indicator */}
                    {steps.length > 0 && (
                        <div className="hidden xl:flex items-center gap-1.5 px-2.5 py-1 rounded-md bg-emerald-500/10 text-emerald-700 dark:text-emerald-400 border border-emerald-500/20 text-[11px] font-medium">
                            <span className="h-1.5 w-1.5 rounded-full bg-emerald-500" />
                            <span>
                                {companyName
                                    ? t('onboarding.savedProgress', 'Progress auto-saved')
                                    : t('onboarding.draftReady', 'Ready to setup')}
                            </span>
                        </div>
                    )}

                    {/* Draft Switcher / Start Fresh Company (when not locked in first-ever company setup) */}
                    {!isInitialSystemOnboarding && (incompleteDrafts.length > 1 || companyName) && (
                        <DropdownMenu>
                            <DropdownMenuTrigger asChild>
                                <Button variant="outline" size="sm" className="hidden md:inline-flex h-8.5 text-xs gap-1.5">
                                    <span>{t('onboarding.drafts', 'Drafts')}</span>
                                    <ChevronDown className="h-3.5 w-3.5 opacity-70" />
                                </Button>
                            </DropdownMenuTrigger>
                            <DropdownMenuContent align="end" className="w-64 p-1.5 rounded-xl">
                                <DropdownMenuLabel className="text-[11px] text-muted-foreground px-2 py-1">
                                    {t('onboarding.unfinishedCompanies', 'Unfinished Company Setups')}
                                </DropdownMenuLabel>
                                {incompleteDrafts.map((draft) => (
                                    <DropdownMenuItem
                                        key={draft.id}
                                        onClick={() =>
                                            router.visit(route('companies.onboarding.show', { company: draft.slug }))
                                        }
                                        className={cn(
                                            'flex items-center justify-between gap-2 text-xs rounded-lg cursor-pointer p-2',
                                            draft.slug === activeCompanySlug && 'bg-secondary font-semibold'
                                        )}
                                    >
                                        <span className="truncate">{draft.name}</span>
                                        <Badge variant="outline" className="text-[10px] shrink-0">
                                            {t('onboarding.stepShort', 'Step')} {draft.onboarding_step}/6
                                        </Badge>
                                    </DropdownMenuItem>
                                ))}
                                <DropdownMenuSeparator className="my-1" />
                                <DropdownMenuItem
                                    onClick={() => router.visit(route('companies.onboarding.show', { fresh: 1 }))}
                                    className="flex items-center gap-2 text-xs rounded-lg cursor-pointer p-2 font-medium"
                                >
                                    <Plus className="h-3.5 w-3.5" />
                                    <span>{t('onboarding.startFreshCompany', 'Start New Company')}</span>
                                </DropdownMenuItem>
                            </DropdownMenuContent>
                        </DropdownMenu>
                    )}

                    {/* Exit to Dashboard / Companies when at least one completed company exists */}
                    {!isInitialSystemOnboarding && (
                        <Button variant="ghost" size="sm" asChild className="h-8.5 text-xs gap-1.5">
                            <Link href={route('dashboard.companies.index')}>
                                <ArrowLeft className={cn('h-3.5 w-3.5', isRTL && 'rotate-180')} />
                                <span className="hidden sm:inline">
                                    {t('onboarding.backToCompanies', 'Companies')}
                                </span>
                            </Link>
                        </Button>
                    )}

                    <LanguageToggle />
                    <AppearanceToggleDropdown />

                    {user && !isInitialSystemOnboarding ? (
                        <>
                            <Separator orientation="vertical" className="h-4 bg-border/70 hidden sm:block" />
                            <DropdownMenu>
                                <DropdownMenuTrigger asChild>
                                    <Button
                                        variant="ghost"
                                        className="flex items-center gap-2 h-9 pl-1.5 pr-2 rounded-full hover:bg-muted"
                                    >
                                        <Avatar className="h-7 w-7 rounded-full border border-border/80">
                                            <AvatarImage src={user.profile_photo_url || user.avatar} alt={user.name} />
                                            <AvatarFallback className="bg-secondary text-foreground text-xs font-bold">
                                                {getInitials(user.name)}
                                            </AvatarFallback>
                                        </Avatar>
                                        <span className="hidden lg:inline-block text-xs font-semibold text-foreground max-w-[110px] truncate">
                                            {user.name}
                                        </span>
                                    </Button>
                                </DropdownMenuTrigger>
                                <DropdownMenuContent align="end" className="w-56 rounded-xl">
                                    <UserMenuContent user={user} />
                                </DropdownMenuContent>
                            </DropdownMenu>
                        </>
                    ) :
                        (<Link href={route('logout')} method="post" className={buttonVariants({ "variant": "destructive", "class": "cursor-pointer" })}>
                            <LogOut className="mr-2 h-4 w-4" />
                            <span>Log out</span>
                        </Link>)
                    }
                </div>
            </header>

            {/* Stepper Navigation Sub-Header */}
            {steps.length > 0 && (
                <div className="sticky top-16 z-30 border-b border-border/70 bg-card/85 backdrop-blur-md">
                    {/* Desktop Horizontal Architectural Stepper */}
                    <div className="hidden lg:block max-w-7xl mx-auto px-6 py-3">
                        <nav aria-label="Onboarding Progress" className="grid grid-cols-6 gap-2">
                            {steps.map((step) => {
                                const isActive = step.id === currentStep;
                                const isUnlocked = step.id <= maxUnlockedStep;
                                const isCompleted = step.id < maxUnlockedStep && step.id !== currentStep;

                                return (
                                    <button
                                        key={step.id}
                                        type="button"
                                        disabled={!isUnlocked}
                                        onClick={() => isUnlocked && onSelectStep?.(step.id)}
                                        className={cn(
                                            'group relative flex items-center gap-2.5 rounded-xl p-2.5 text-left rtl:text-right transition-all duration-150 border',
                                            isActive &&
                                            'bg-primary text-primary-foreground border-primary shadow-xs cursor-pointer',
                                            !isActive &&
                                            isUnlocked &&
                                            'bg-background/80 hover:bg-muted/80 text-foreground border-border/70 cursor-pointer',
                                            !isUnlocked &&
                                            'bg-muted/30 text-muted-foreground/60 border-transparent cursor-not-allowed opacity-70'
                                        )}
                                    >
                                        <div
                                            className={cn(
                                                'flex h-7 w-7 shrink-0 items-center justify-center rounded-lg text-xs font-bold transition-colors',
                                                isActive && 'bg-primary-foreground/15 text-primary-foreground',
                                                !isActive && isCompleted && 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-400',
                                                !isActive && !isCompleted && isUnlocked && 'bg-secondary text-foreground',
                                                !isUnlocked && 'bg-muted text-muted-foreground'
                                            )}
                                        >
                                            {isCompleted ? (
                                                <Check className="h-3.5 w-3.5" />
                                            ) : !isUnlocked ? (
                                                <Lock className="h-3 w-3" />
                                            ) : (
                                                step.id
                                            )}
                                        </div>

                                        <div className="min-w-0 flex-1">
                                            <p
                                                className={cn(
                                                    'text-xs font-bold truncate leading-tight',
                                                    isActive ? 'text-primary-foreground' : 'text-foreground'
                                                )}
                                            >
                                                {step.shortTitle}
                                            </p>
                                            <p
                                                className={cn(
                                                    'text-[10px] truncate mt-0.5',
                                                    isActive
                                                        ? 'text-primary-foreground/75'
                                                        : 'text-muted-foreground'
                                                )}
                                            >
                                                {step.badge || step.description}
                                            </p>
                                        </div>
                                    </button>
                                );
                            })}
                        </nav>
                    </div>

                    {/* Mobile & Tablet Compact Stepper + Drawer */}
                    <div className="lg:hidden px-4 py-2.5 space-y-2">
                        <div className="flex items-center justify-between gap-3">
                            <div className="min-w-0">
                                <p className="text-[11px] font-semibold uppercase tracking-wider text-muted-foreground">
                                    {t('onboarding.stepOf', 'Step')} {currentStep} / {steps.length}
                                </p>
                                <p className="text-sm font-bold text-foreground truncate">
                                    {activeStepMeta?.title}
                                </p>
                            </div>

                            <Sheet open={mobileStepsOpen} onOpenChange={setMobileStepsOpen}>
                                <SheetTrigger asChild>
                                    <Button variant="outline" size="sm" className="h-8 text-xs gap-1.5 shrink-0">
                                        <ListChecks className="h-3.5 w-3.5" />
                                        <span>{t('onboarding.allSteps', 'Steps')}</span>
                                    </Button>
                                </SheetTrigger>
                                <SheetContent side={isRTL ? 'left' : 'right'} className="w-80 sm:w-96 p-5">
                                    <SheetHeader className="text-left rtl:text-right pb-4 border-b border-border/70">
                                        <SheetTitle className="text-base font-bold">
                                            {t('onboarding.setupSteps', 'Company Setup Steps')}
                                        </SheetTitle>
                                        <SheetDescription className="text-xs">
                                            {t('onboarding.jumpAnyStep', 'Jump to any unlocked step. All progress is saved.')}
                                        </SheetDescription>
                                    </SheetHeader>

                                    <div className="mt-4 space-y-2">
                                        {steps.map((step) => {
                                            const isActive = step.id === currentStep;
                                            const isUnlocked = step.id <= maxUnlockedStep;
                                            const isCompleted = step.id < maxUnlockedStep && step.id !== currentStep;

                                            return (
                                                <button
                                                    key={step.id}
                                                    type="button"
                                                    disabled={!isUnlocked}
                                                    onClick={() => {
                                                        if (isUnlocked) {
                                                            onSelectStep?.(step.id);
                                                            setMobileStepsOpen(false);
                                                        }
                                                    }}
                                                    className={cn(
                                                        'w-full flex items-center gap-3 p-3 rounded-xl border text-left rtl:text-right transition-all',
                                                        isActive && 'bg-primary text-primary-foreground border-primary',
                                                        !isActive && isUnlocked && 'bg-card hover:bg-muted border-border/70',
                                                        !isUnlocked && 'bg-muted/30 border-transparent opacity-60 cursor-not-allowed'
                                                    )}
                                                >
                                                    <div
                                                        className={cn(
                                                            'flex h-8 w-8 shrink-0 items-center justify-center rounded-lg text-xs font-bold',
                                                            isActive && 'bg-primary-foreground/15 text-primary-foreground',
                                                            !isActive && isCompleted && 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-400',
                                                            !isActive && !isCompleted && 'bg-muted text-foreground'
                                                        )}
                                                    >
                                                        {isCompleted ? <Check className="h-4 w-4" /> : step.id}
                                                    </div>
                                                    <div className="min-w-0 flex-1">
                                                        <p className="text-xs font-bold truncate">{step.title}</p>
                                                        <p
                                                            className={cn(
                                                                'text-[11px] truncate',
                                                                isActive ? 'text-primary-foreground/80' : 'text-muted-foreground'
                                                            )}
                                                        >
                                                            {step.badge || step.description}
                                                        </p>
                                                    </div>
                                                </button>
                                            );
                                        })}
                                    </div>
                                </SheetContent>
                            </Sheet>
                        </div>

                        <div className="h-1.5 w-full rounded-full bg-muted overflow-hidden">
                            <div
                                className="h-full bg-primary transition-all duration-300 ease-out rounded-full"
                                style={{ width: `${progressPercent}%` }}
                            />
                        </div>
                    </div>
                </div>
            )}

            {/* Main Centered Content Area */}
            <main className="flex-1 w-full max-w-6xl mx-auto px-4 sm:px-6 lg:px-8 py-6 sm:py-8">
                {children}
            </main>

            {/* Subtle Enterprise Trust Footer */}
            <footer className="border-t border-border/60 py-4 px-6 text-center text-[11px] text-muted-foreground">
                <div className="max-w-6xl mx-auto flex flex-col sm:flex-row items-center justify-between gap-2">
                    <span className="inline-flex items-center gap-1.5">
                        <ShieldCheck className="h-3.5 w-3.5" />
                        {t('onboarding.footerSecurity', 'Every step is saved automatically to your workspace database.')}
                    </span>
                    <span>Drexsta Enterprise Management</span>
                </div>
            </footer>

            <Toaster />
        </AppShell>
    );
}
