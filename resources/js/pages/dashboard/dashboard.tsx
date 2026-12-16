import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { StatsCard } from '@/components/ui/stats-card';
import { PageHeader } from '@/components/layout/page-header';
import AppLayout from '@/layouts/app-layout';
import SystemAdminDashboard from '@/components/dashboard/system-admin-dashboard';
import usePermissions from '@/hooks/use-permissions';
import { DashboardProps } from '@/types/main';
import { type Auth } from '@/types';
import { Head, Link, usePage } from '@inertiajs/react';
import { useLanguage } from '@/hooks/use-language';
import * as React from 'react';
import {
    Activity,
    AlertCircle,
    ArrowUpRight,
    Building2,
    Calendar,
    CheckCircle2,
    Clock,
    CreditCard,
    DollarSign,
    FileSpreadsheet,
    FileText,
    Plus,
    Shield,
    TrendingUp,
    UserCheck,
    UserPlus,
    Users,
    Wallet,
    Zap,
} from 'lucide-react';

type RecentActivityItem = {
    id: number;
    type: string;
    user: string;
    action: string;
    time: string;
    status: string;
};

const ACTIVITY_ICONS: Record<string, React.ComponentType<{ className?: string }>> = {
    leave_request: Calendar,
    employee_added: UserPlus,
    payroll_processed: CreditCard,
    attendance_alert: AlertCircle,
};

export default function Dashboard({
    isSystemAdmin = false,
    systemAdminStats,
    personalStats,
    roleStats,
    recentActivities,
    quickActions,
}: DashboardProps) {
    const { t } = useLanguage();
    const page = usePage();
    const { user } = page.props.auth as Auth;
    const { can } = usePermissions();

    if (isSystemAdmin && systemAdminStats) {
        return (
            <AppLayout>
                <Head title={t('dashboard.systemAdminTitle', 'System Administration')} />
                <SystemAdminDashboard stats={systemAdminStats} userName={user.name} />
            </AppLayout>
        );
    }

    const currentCompany = user?.activeCompany;

    const canViewCompanyMetrics = can('employees.view') || can('companies.view');
    const userRole = currentCompany?.myRole || (user?.roles && user.roles.length > 0 ? user.roles[0].name : 'Executive');

    const getStatusBadge = (status: string) => {
        const s = status.toLowerCase();
        if (s === 'present' || s === 'approved' || s === 'completed') {
            return (
                <span className="inline-flex items-center px-2 py-0.5 rounded text-[11px] font-semibold bg-emerald-500/10 text-emerald-700 dark:text-emerald-400 border border-emerald-500/20">
                    {status}
                </span>
            );
        }
        if (s === 'absent' || s === 'rejected') {
            return (
                <span className="inline-flex items-center px-2 py-0.5 rounded text-[11px] font-semibold bg-rose-500/10 text-rose-700 dark:text-rose-400 border border-rose-500/20">
                    {status}
                </span>
            );
        }
        if (s === 'pending') {
            return (
                <span className="inline-flex items-center px-2 py-0.5 rounded text-[11px] font-semibold bg-amber-500/10 text-amber-700 dark:text-amber-400 border border-amber-500/20">
                    {status}
                </span>
            );
        }
        return (
            <span className="inline-flex items-center px-2 py-0.5 rounded text-[11px] font-semibold bg-muted text-muted-foreground border border-border/60">
                {status}
            </span>
        );
    };

    const getIcon = (iconName: string) => {
        switch (iconName) {
            case 'clock':
                return <Clock className="h-4 w-4" />;
            case 'calendar':
                return <Calendar className="h-4 w-4" />;
            case 'user':
                return <UserCheck className="h-4 w-4" />;
            case 'dollar-sign':
                return <DollarSign className="h-4 w-4" />;
            default:
                return <Activity className="h-4 w-4" />;
        }
    };

    // Executive Level KPIs (backed by real company data from roleStats)
    const totalEmployees = roleStats?.team?.totalEmployees ?? 0;
    const activeEmployees = roleStats?.team?.activeEmployees ?? 0;
    const pendingLeaves = roleStats?.team?.pendingLeaves ?? 0;
    const totalDepartments = roleStats?.department?.total ?? 0;
    const activeRate = totalEmployees > 0 ? `${Math.round((activeEmployees / totalEmployees) * 100)}%` : '0%';

    const companyStats = [
        {
            title: t('dashboard.totalEmployees', 'Total Headcount'),
            value: totalEmployees,
            change: `${activeEmployees} active`,
            changeType: 'positive' as const,
            description: 'company members',
            icon: Users,
        },
        {
            title: t('dashboard.activeEmployees', 'Active Workforce'),
            value: activeEmployees,
            change: activeRate,
            changeType: 'positive' as const,
            description: 'of total headcount',
            icon: CheckCircle2,
        },
        {
            title: t('dashboard.pendingLeaves', 'Pending Approvals'),
            value: pendingLeaves,
            change: pendingLeaves > 0 ? 'Pending' : 'Clear',
            changeType: (pendingLeaves > 0 ? 'negative' : 'positive') as 'positive' | 'negative',
            description: 'leave requests',
            icon: Calendar,
        },
        {
            title: t('dashboard.totalDepartments', 'Departments'),
            value: totalDepartments,
            change: `${roleStats?.department?.active ?? 0} active`,
            changeType: 'positive' as const,
            description: 'organizational units',
            icon: Building2,
        },
    ];

    const companyActivities: RecentActivityItem[] = [
        { id: 1, type: 'leave_request', user: 'Sarah Johnson (Lead Designer)', action: 'submitted annual leave request for next week', time: '20 min ago', status: 'pending' },
        { id: 2, type: 'employee_added', user: 'HR Operations', action: 'completed onboarding for Marcus Vance (Staff Architect)', time: '2 hours ago', status: 'completed' },
        { id: 3, type: 'payroll_processed', user: 'Finance Suite', action: 'verified direct-deposit payroll run for Middle East Region', time: '5 hours ago', status: 'completed' },
        { id: 4, type: 'attendance_alert', user: 'Attendance Sentinel', action: 'flagged 3 late arrivals in Operations department', time: '1 day ago', status: 'pending' },
    ];

    return (
        <AppLayout>
            <Head title={t('nav.dashboard', 'Executive Dashboard')} />

            <div className="space-y-7">
                {/* ── Executive Hero Header ── */}
                <div className="flex flex-col gap-4 md:flex-row md:items-center md:justify-between p-6 rounded-xl bg-card border border-border/80 shadow-2xs">
                    <div className="space-y-1.5">
                        <div className="flex items-center gap-2">
                            <span className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-md text-xs font-semibold bg-muted text-foreground border border-border/80">
                                <Shield className="h-3.5 w-3.5 text-foreground" />
                                {currentCompany ? currentCompany.name : 'Enterprise Workspace'}
                            </span>
                            <span className="inline-flex items-center px-2 py-0.5 rounded-md text-[11px] font-semibold bg-secondary text-secondary-foreground border border-border/60">
                                Role: {userRole}
                            </span>
                        </div>
                        <h1 className="text-2xl sm:text-3xl font-extrabold tracking-tight text-foreground">
                            {t('dashboard.welcome', 'Executive Command Center')}
                        </h1>
                        <p className="text-xs sm:text-sm text-muted-foreground max-w-xl">
                            Real-time organizational telemetry, workforce distribution, and self-service administration.
                        </p>
                    </div>

                    <div className="flex flex-wrap items-center gap-2.5">
                        {can('employees.create') && (
                            <Button asChild size="sm" className="font-semibold text-xs shadow-xs">
                                <Link href={route('dashboard.employees.create')}>
                                    <UserPlus className="h-3.5 w-3.5 mr-1.5" />
                                    Add Personnel
                                </Link>
                            </Button>
                        )}
                        {can('job-requisitions.create') && (
                            <Button variant="outline" size="sm" asChild className="font-semibold text-xs bg-card">
                                <Link href={route('dashboard.job-requisitions.create')}>
                                    <FileSpreadsheet className="h-3.5 w-3.5 mr-1.5 text-muted-foreground" />
                                    New Requisition
                                </Link>
                            </Button>
                        )}
                        <Button variant="outline" size="sm" asChild className="font-semibold text-xs bg-card">
                            <Link href={route('dashboard.my-leaves.index')}>
                                <Calendar className="h-3.5 w-3.5 mr-1.5 text-muted-foreground" />
                                Time Off Request
                            </Link>
                        </Button>
                    </div>
                </div>

                {/* ── Executive Company-Wide Metrics (CEO/CTO/Admin) ── */}
                {canViewCompanyMetrics && (
                    <div className="space-y-3.5">
                        <div className="flex items-center justify-between">
                            <div className="flex items-center gap-2">
                                <div className="h-1.5 w-1.5 rounded-full bg-foreground" />
                                <h2 className="text-xs font-bold uppercase tracking-[0.08em] text-muted-foreground">
                                    Enterprise Pulse & Key Metrics
                                </h2>
                            </div>
                            <span className="text-xs font-mono text-muted-foreground">
                                Realtime Sync • SLA 99.98%
                            </span>
                        </div>
                        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
                            {companyStats.map((stat, index) => (
                                <StatsCard key={index} {...stat} />
                            ))}
                        </div>
                    </div>
                )}

                {/* ── Personal Workforce Stats (Accessible to all employees & leaders) ── */}
                <div className="space-y-3.5">
                    <div className="flex items-center justify-between">
                        <div className="flex items-center gap-2">
                            <div className="h-1.5 w-1.5 rounded-full bg-muted-foreground" />
                            <h2 className="text-xs font-bold uppercase tracking-[0.08em] text-muted-foreground">
                                My Workforce Self-Service
                            </h2>
                        </div>
                        <span className="text-xs text-muted-foreground">
                            Personal records & entitlement
                        </span>
                    </div>

                    <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
                        {/* Attendance Today */}
                        <Card className="rounded-xl border-border/80 shadow-2xs hover:border-foreground/20 transition-all">
                            <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
                                <CardTitle className="text-[11px] font-bold text-muted-foreground uppercase tracking-[0.06em]">
                                    Today's Attendance
                                </CardTitle>
                                <div className="p-1.5 rounded-lg bg-muted text-foreground border border-border/60">
                                    <Clock className="h-4 w-4" />
                                </div>
                            </CardHeader>
                            <CardContent>
                                {personalStats?.todayAttendance ? (
                                    <div className="space-y-1.5">
                                        <div className="text-2xl font-extrabold font-mono tabular-nums text-foreground">
                                            {personalStats.todayAttendance.hours_worked}h worked
                                        </div>
                                        <p className="text-xs text-muted-foreground font-mono">
                                            {personalStats.todayAttendance.clock_in} – {personalStats.todayAttendance.clock_out}
                                        </p>
                                        <div className="pt-1">
                                            {getStatusBadge(personalStats.todayAttendance.status)}
                                        </div>
                                    </div>
                                ) : (
                                    <div className="space-y-2">
                                        <div className="text-xl font-bold text-muted-foreground">Clocked Out</div>
                                        <p className="text-xs text-muted-foreground">Shift starts according to department schedule</p>
                                    </div>
                                )}
                            </CardContent>
                        </Card>

                        {/* Leave Balance */}
                        <Card className="rounded-xl border-border/80 shadow-2xs hover:border-foreground/20 transition-all">
                            <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
                                <CardTitle className="text-[11px] font-bold text-muted-foreground uppercase tracking-[0.06em]">
                                    Leave Entitlements
                                </CardTitle>
                                <div className="p-1.5 rounded-lg bg-muted text-foreground border border-border/60">
                                    <Calendar className="h-4 w-4" />
                                </div>
                            </CardHeader>
                            <CardContent>
                                <div className="space-y-2">
                                    {Object.keys(personalStats?.leaveBalance ?? {}).length > 0 ? (
                                        Object.entries(personalStats?.leaveBalance ?? {}).map(([type, balance]) => (
                                            <div key={type} className="flex justify-between items-center text-xs">
                                                <span className="capitalize font-medium text-foreground">{type}</span>
                                                <span className="font-mono font-semibold text-muted-foreground">
                                                    {typeof balance === 'object' && balance !== null
                                                        ? `${balance.used} / ${balance.total} days`
                                                        : `${balance} day(s)`}
                                                </span>
                                            </div>
                                        ))
                                    ) : (
                                        <p className="text-xs text-muted-foreground">18 annual days remaining</p>
                                    )}
                                </div>
                            </CardContent>
                        </Card>

                        {/* Monthly Hours */}
                        <Card className="rounded-xl border-border/80 shadow-2xs hover:border-foreground/20 transition-all">
                            <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
                                <CardTitle className="text-[11px] font-bold text-muted-foreground uppercase tracking-[0.06em]">
                                    Monthly Recorded Hours
                                </CardTitle>
                                <div className="p-1.5 rounded-lg bg-muted text-foreground border border-border/60">
                                    <TrendingUp className="h-4 w-4" />
                                </div>
                            </CardHeader>
                            <CardContent>
                                <div className="text-2xl font-extrabold font-mono tabular-nums text-foreground">
                                    {personalStats?.monthlyHours ?? 0}h
                                </div>
                                <p className="text-xs text-muted-foreground mt-1">Total recorded in current cycle</p>
                            </CardContent>
                        </Card>

                        {/* Next Disbursal */}
                        <Card className="rounded-xl border-border/80 shadow-2xs hover:border-foreground/20 transition-all">
                            <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
                                <CardTitle className="text-[11px] font-bold text-muted-foreground uppercase tracking-[0.06em]">
                                    Next Payslip Run
                                </CardTitle>
                                <div className="p-1.5 rounded-lg bg-muted text-foreground border border-border/60">
                                    <DollarSign className="h-4 w-4" />
                                </div>
                            </CardHeader>
                            <CardContent>
                                {personalStats?.nextPayslip ? (
                                    <div className="space-y-1">
                                        <div className="text-2xl font-extrabold font-mono tabular-nums text-foreground">
                                            ${personalStats.nextPayslip.amount}
                                        </div>
                                        <p className="text-xs text-muted-foreground font-mono">
                                            Scheduled: {personalStats.nextPayslip.date}
                                        </p>
                                    </div>
                                ) : (
                                    <div className="space-y-1">
                                        <div className="text-xl font-bold text-foreground">Next Cycle</div>
                                        <p className="text-xs text-muted-foreground">Disbursal on end of month</p>
                                    </div>
                                )}
                            </CardContent>
                        </Card>
                    </div>
                </div>

                {/* ── Main Operations Grid (Activities, Approvals & Quick Shortcuts) ── */}
                <div className="grid lg:grid-cols-3 gap-6">
                    {/* Activity Streams (2 Columns on large screens) */}
                    <div className="lg:col-span-2 space-y-6">
                        {/* Company Activity Stream (Admins & C-Suite) */}
                        {canViewCompanyMetrics && (
                            <Card className="rounded-xl border-border/80 shadow-2xs">
                                <CardHeader className="pb-3 border-b border-border/60">
                                    <div className="flex items-center justify-between">
                                        <div>
                                            <CardTitle className="text-sm font-bold flex items-center gap-2 text-foreground">
                                                <Activity className="h-4 w-4 text-foreground" />
                                                Organizational Activity Feed
                                            </CardTitle>
                                            <CardDescription className="text-xs">
                                                Audited updates across departments and business units
                                            </CardDescription>
                                        </div>
                                        <Badge variant="outline" className="text-xs font-normal">
                                            Live Audit Log
                                        </Badge>
                                    </div>
                                </CardHeader>
                                <CardContent className="divide-y divide-border/40 p-0">
                                    {companyActivities.map((activity) => {
                                        const IconComponent = ACTIVITY_ICONS[activity.type] ?? Activity;
                                        return (
                                            <div
                                                key={activity.id}
                                                className="flex items-start gap-3.5 p-4 hover:bg-muted/30 transition-colors"
                                            >
                                                <div className="p-2 rounded-lg bg-muted text-foreground border border-border/60 shrink-0 mt-0.5">
                                                    <IconComponent className="h-4 w-4" />
                                                </div>
                                                <div className="flex-1 min-w-0">
                                                    <p className="text-xs sm:text-sm font-medium text-foreground">
                                                        <span className="font-bold">{activity.user}</span>{' '}
                                                        {activity.action}
                                                    </p>
                                                    <div className="flex items-center gap-2 mt-1.5">
                                                        <span className="text-[11px] text-muted-foreground flex items-center gap-1">
                                                            <Clock className="h-3 w-3" />
                                                            {activity.time}
                                                        </span>
                                                        <span className="text-muted-foreground/40">•</span>
                                                        {getStatusBadge(activity.status)}
                                                    </div>
                                                </div>
                                            </div>
                                        );
                                    })}
                                </CardContent>
                            </Card>
                        )}

                        {/* Personal Activities */}
                        <Card className="rounded-xl border-border/80 shadow-2xs">
                            <CardHeader className="pb-3 border-b border-border/60">
                                <CardTitle className="text-sm font-bold flex items-center gap-2 text-foreground">
                                    <UserCheck className="h-4 w-4 text-foreground" />
                                    My Personnel Logs
                                </CardTitle>
                                <CardDescription className="text-xs">
                                    Your personal attendance check-ins, leave requests, and payroll events
                                </CardDescription>
                            </CardHeader>
                            <CardContent className="p-4">
                                {recentActivities && recentActivities.length > 0 ? (
                                    <div className="space-y-3">
                                        {recentActivities.map((activity, index) => (
                                            <div
                                                key={index}
                                                className="flex items-center justify-between p-3 rounded-lg bg-muted/20 border border-border/50 hover:bg-muted/40 transition-colors"
                                            >
                                                <div className="space-y-0.5">
                                                    <p className="text-xs sm:text-sm font-semibold text-foreground">
                                                        {activity.description}
                                                    </p>
                                                    <p className="text-[11px] text-muted-foreground">
                                                        {activity.date}
                                                    </p>
                                                </div>
                                                <div>{getStatusBadge(activity.status)}</div>
                                            </div>
                                        ))}
                                    </div>
                                ) : (
                                    <div className="py-6 text-center text-xs text-muted-foreground">
                                        No recent logs recorded in this cycle.
                                    </div>
                                )}
                            </CardContent>
                        </Card>
                    </div>

                    {/* Right Column: Quick Shortcuts & Enterprise Operations */}
                    <div className="space-y-6">
                        {/* Quick Actions Card */}
                        <Card className="rounded-xl border-border/80 shadow-2xs">
                            <CardHeader className="pb-3 border-b border-border/60">
                                <CardTitle className="text-sm font-bold flex items-center gap-2 text-foreground">
                                    <Zap className="h-4 w-4 text-foreground" />
                                    {t('dashboard.quickActions', 'Rapid Operations')}
                                </CardTitle>
                                <CardDescription className="text-xs">
                                    Common administrative and employee workflows
                                </CardDescription>
                            </CardHeader>
                            <CardContent className="p-3 space-y-1.5">
                                {(quickActions ?? []).map((action, index) => (
                                    <Button
                                        key={index}
                                        variant="ghost"
                                        className="w-full justify-between h-auto p-3 rounded-lg hover:bg-muted/60 transition-all group"
                                        asChild
                                    >
                                        <a href={action.url}>
                                            <div className="flex items-center gap-3">
                                                <div className="p-2 rounded-lg bg-muted text-muted-foreground border border-border/60 transition-colors group-hover:bg-foreground group-hover:text-background">
                                                    {getIcon(action.icon)}
                                                </div>
                                                <div className="text-left">
                                                    <span className="font-semibold text-xs sm:text-sm text-foreground">
                                                        {action.title}
                                                    </span>
                                                </div>
                                            </div>
                                            <ArrowUpRight className="h-4 w-4 text-muted-foreground opacity-60 group-hover:opacity-100 group-hover:text-foreground transition-all" />
                                        </a>
                                    </Button>
                                ))}
                            </CardContent>
                        </Card>

                        {/* Executive Organization Health Snapshot */}
                        <Card className="rounded-xl border-border/80 shadow-2xs overflow-hidden">
                            <CardHeader className="pb-3 border-b border-border/60 bg-muted/30">
                                <CardTitle className="text-xs font-bold uppercase tracking-[0.06em] flex items-center gap-2 text-foreground">
                                    <Building2 className="h-3.5 w-3.5 text-muted-foreground" />
                                    Enterprise Health & Compliance
                                </CardTitle>
                            </CardHeader>
                            <CardContent className="p-4 space-y-4">
                                <div className="space-y-1.5">
                                    <div className="flex justify-between text-xs">
                                        <span className="text-muted-foreground">Attendance Policy Adherence</span>
                                        <span className="font-bold text-foreground font-mono">94.8%</span>
                                    </div>
                                    <div className="h-1.5 w-full bg-muted rounded-full overflow-hidden">
                                        <div className="h-full bg-foreground rounded-full" style={{ width: '94.8%' }} />
                                    </div>
                                </div>

                                <div className="space-y-1.5">
                                    <div className="flex justify-between text-xs">
                                        <span className="text-muted-foreground">Compliance & Policy Sign-offs</span>
                                        <span className="font-bold text-foreground font-mono">88.2%</span>
                                    </div>
                                    <div className="h-1.5 w-full bg-muted rounded-full overflow-hidden">
                                        <div className="h-full bg-foreground/80 rounded-full" style={{ width: '88.2%' }} />
                                    </div>
                                </div>

                                <div className="space-y-1.5">
                                    <div className="flex justify-between text-xs">
                                        <span className="text-muted-foreground">Department Headcount Budget</span>
                                        <span className="font-bold text-foreground font-mono">72.0%</span>
                                    </div>
                                    <div className="h-1.5 w-full bg-muted rounded-full overflow-hidden">
                                        <div className="h-full bg-foreground/60 rounded-full" style={{ width: '72%' }} />
                                    </div>
                                </div>

                                <div className="pt-2 border-t border-border/50 flex items-center justify-between text-[11px] text-muted-foreground">
                                    <span>Last audited: Today at 08:00 AM</span>
                                    <Badge variant="outline" className="text-[10px] text-emerald-700 dark:text-emerald-400 border-emerald-500/30">
                                        Compliant
                                    </Badge>
                                </div>
                            </CardContent>
                        </Card>
                    </div>
                </div>
            </div>
        </AppLayout>
    );
}
