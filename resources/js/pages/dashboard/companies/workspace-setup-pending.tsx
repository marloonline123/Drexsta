import { Head, Link } from '@inertiajs/react';
import OnboardingLayout from '@/layouts/onboarding-layout';
import { Card, CardContent } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { useLanguage } from '@/hooks/use-language';
import { Building2, Clock, LogOut, RefreshCw } from 'lucide-react';

export default function WorkspaceSetupPending() {
    const { t } = useLanguage();

    return (
        <OnboardingLayout isInitialSystemOnboarding>
            <Head title={t('onboarding.pendingTitle', 'Workspace Setup in Progress')} />

            <div className="min-h-[65vh] flex items-center justify-center">
                <Card className="w-full max-w-lg rounded-2xl border-border/80 shadow-sm">
                    <CardContent className="p-8 text-center space-y-6">
                        <div className="mx-auto flex h-14 w-14 items-center justify-center rounded-2xl bg-secondary text-foreground border border-border/80">
                            <Building2 className="h-7 w-7" />
                        </div>

                        <div className="space-y-2">
                            <div className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-xs font-semibold bg-amber-500/10 text-amber-700 dark:text-amber-400 border border-amber-500/20">
                                <Clock className="h-3.5 w-3.5" />
                                <span>{t('onboarding.pendingBadge', 'Initial Configuration Required')}</span>
                            </div>

                            <h1 className="text-2xl font-extrabold tracking-tight text-foreground">
                                {t('onboarding.pendingHeading', 'Workspace Setup in Progress')}
                            </h1>

                            <p className="text-sm text-muted-foreground leading-relaxed">
                                {t(
                                    'onboarding.pendingDescription',
                                    'Your system administrator has not completed setting up the initial company workspace yet. Please check back shortly or contact your administrator.'
                                )}
                            </p>
                        </div>

                        <div className="flex flex-col sm:flex-row items-center justify-center gap-3 pt-2">
                            <Button
                                variant="default"
                                className="w-full sm:w-auto gap-2"
                                onClick={() => window.location.reload()}
                            >
                                <RefreshCw className="h-4 w-4" />
                                <span>{t('onboarding.checkStatus', 'Check Again')}</span>
                            </Button>

                            <Button variant="outline" asChild className="w-full sm:w-auto gap-2">
                                <Link href={route('logout')} method="post" as="button">
                                    <LogOut className="h-4 w-4" />
                                    <span>{t('nav.logout', 'Sign Out')}</span>
                                </Link>
                            </Button>
                        </div>
                    </CardContent>
                </Card>
            </div>
        </OnboardingLayout>
    );
}
