import * as React from 'react';
import { Link } from '@inertiajs/react';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { PageHeader } from '@/components/layout/page-header';
import { StatsCard } from '@/components/ui/stats-card';
import { useLanguage } from '@/hooks/use-language';
import { type SystemAdminStats } from '@/types/main';
import {
    ArrowUpRight,
    Building2,
    CheckCircle2,
    Clock,
    KeyRound,
    Plus,
    ShieldCheck,
    UserPlus,
    Users,
} from 'lucide-react';

interface SystemAdminDashboardProps {
    stats: SystemAdminStats;
    userName: string;
}

export default function SystemAdminDashboard({ stats, userName }: SystemAdminDashboardProps) {
    const { t } = useLanguage();

    return (
        <div className="space-y-6">
            <PageHeader
                title={t('dashboard.systemAdminTitle', 'System Administration')}
                description={t(
                    'dashboard.systemAdminSubtitle',
                    `Welcome back, ${userName}. Manage platform companies, user registrations, and company creation quotas.`
                )}
            >
                <div className="flex items-center gap-2">
                    <Button variant="outline" size="sm" asChild className="gap-1.5">
                        <Link href={route('dashboard.companies.index')}>
                            <Building2 className="h-4 w-4" />
                            <span>{t('nav.companies', 'Companies')}</span>
                        </Link>
                    </Button>
                    <Button size="sm" asChild className="gap-1.5">
                        <Link href={route('dashboard.users.index')}>
                            <UserPlus className="h-4 w-4" />
                            <span>{t('users.manageUsers', 'Manage Users')}</span>
                        </Link>
                    </Button>
                </div>
            </PageHeader>

            {/* System KPIs */}
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
                <StatsCard
                    title={t('dashboard.totalCompanies', 'Total Companies')}
                    value={stats.totalCompanies}
                    description={`${stats.activeCompanies} ${t('common.active', 'active')}`}
                    icon={Building2}
                />
                <StatsCard
                    title={t('dashboard.pendingOnboarding', 'Pending Onboarding')}
                    value={stats.pendingOnboarding}
                    description={t('dashboard.awaitingCompletion', 'Drafts in setup')}
                    icon={Clock}
                />
                <StatsCard
                    title={t('dashboard.totalUsers', 'Registered Users')}
                    value={stats.totalUsers}
                    description={t('dashboard.platformAccounts', 'Platform accounts')}
                    icon={Users}
                />
                <StatsCard
                    title={t('dashboard.companyCreators', 'Active Company Creators')}
                    value={stats.usersWithCreatorQuota}
                    description={t('dashboard.withCreatePermission', 'Hold companies.create')}
                    icon={KeyRound}
                />
            </div>

            {/* Two-column System Widgets */}
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
                {/* Recent Companies */}
                <Card className="border-border/80 shadow-xs">
                    <CardHeader className="flex flex-row items-center justify-between pb-3">
                        <div>
                            <CardTitle className="text-base font-bold flex items-center gap-2">
                                <Building2 className="h-4 w-4 text-primary" />
                                {t('dashboard.recentCompanies', 'Recent Companies')}
                            </CardTitle>
                            <CardDescription>
                                {t('dashboard.recentCompaniesDesc', 'Latest organizations registered on the platform')}
                            </CardDescription>
                        </div>
                        <Button variant="ghost" size="sm" asChild className="gap-1 text-xs">
                            <Link href={route('dashboard.companies.index')}>
                                <span>{t('common.viewAll', 'View All')}</span>
                                <ArrowUpRight className="h-3.5 w-3.5" />
                            </Link>
                        </Button>
                    </CardHeader>
                    <CardContent className="space-y-3">
                        {stats.recentCompanies.length === 0 ? (
                            <p className="text-sm text-muted-foreground py-6 text-center">
                                {t('companies.empty', 'No companies created yet.')}
                            </p>
                        ) : (
                            stats.recentCompanies.map((company) => (
                                <div
                                    key={company.id}
                                    className="flex items-center justify-between gap-3 p-3 rounded-xl border border-border/70 bg-muted/20"
                                >
                                    <div className="min-w-0">
                                        <p className="text-sm font-semibold text-foreground truncate">
                                            {company.name}
                                        </p>
                                        <p className="text-xs text-muted-foreground truncate">
                                            {company.industry || 'General'} • {company.created_at}
                                        </p>
                                    </div>
                                    <div className="flex items-center gap-2 shrink-0">
                                        {company.onboarding_completed ? (
                                            <Badge variant="secondary" className="gap-1 text-[11px] bg-emerald-500/10 text-emerald-700 dark:text-emerald-400">
                                                <CheckCircle2 className="h-3 w-3" />
                                                {t('common.ready', 'Ready')}
                                            </Badge>
                                        ) : (
                                            <Badge variant="secondary" className="text-[11px] bg-amber-500/10 text-amber-700 dark:text-amber-400">
                                                {t('common.onboarding', 'Onboarding')}
                                            </Badge>
                                        )}
                                    </div>
                                </div>
                            ))
                        )}
                    </CardContent>
                </Card>

                {/* Recent Users & Creation Quotas */}
                <Card className="border-border/80 shadow-xs">
                    <CardHeader className="flex flex-row items-center justify-between pb-3">
                        <div>
                            <CardTitle className="text-base font-bold flex items-center gap-2">
                                <ShieldCheck className="h-4 w-4 text-primary" />
                                {t('dashboard.recentUsers', 'Recent Users & Quotas')}
                            </CardTitle>
                            <CardDescription>
                                {t('dashboard.recentUsersDesc', 'User registrations and company creation permissions')}
                            </CardDescription>
                        </div>
                        <Button variant="ghost" size="sm" asChild className="gap-1 text-xs">
                            <Link href={route('dashboard.users.index')}>
                                <span>{t('common.manage', 'Manage')}</span>
                                <ArrowUpRight className="h-3.5 w-3.5" />
                            </Link>
                        </Button>
                    </CardHeader>
                    <CardContent className="space-y-3">
                        {stats.recentUsers.length === 0 ? (
                            <p className="text-sm text-muted-foreground py-6 text-center">
                                {t('users.empty', 'No users found.')}
                            </p>
                        ) : (
                            stats.recentUsers.map((u) => (
                                <div
                                    key={u.id}
                                    className="flex items-center justify-between gap-3 p-3 rounded-xl border border-border/70 bg-muted/20"
                                >
                                    <div className="min-w-0">
                                        <p className="text-sm font-semibold text-foreground truncate">{u.name}</p>
                                        <p className="text-xs text-muted-foreground truncate">{u.email}</p>
                                    </div>
                                    <div className="shrink-0">
                                        {u.can_create_company ? (
                                            <Badge variant="secondary" className="text-[11px] bg-primary/10 text-primary">
                                                {u.company_creation_remaining === null
                                                    ? t('users.unlimitedQuota', 'Unlimited companies')
                                                    : `${u.company_creation_remaining} ${t('users.remaining', 'remaining')}`}
                                            </Badge>
                                        ) : (
                                            <Badge variant="outline" className="text-[11px] text-muted-foreground">
                                                {t('users.noCreatePermission', 'No create permission')}
                                            </Badge>
                                        )}
                                    </div>
                                </div>
                            ))
                        )}
                    </CardContent>
                </Card>
            </div>
        </div>
    );
}
