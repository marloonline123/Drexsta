import * as React from 'react';
import { Link, router, usePage } from '@inertiajs/react';
import { Breadcrumbs } from '@/components/breadcrumbs';
import { SidebarTrigger } from '@/components/ui/sidebar';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { Separator } from '@/components/ui/separator';
import {
    DropdownMenu,
    DropdownMenuContent,
    DropdownMenuItem,
    DropdownMenuLabel,
    DropdownMenuSeparator,
    DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu';
import { Avatar, AvatarFallback, AvatarImage } from '@/components/ui/avatar';
import { Tooltip, TooltipContent, TooltipProvider, TooltipTrigger } from '@/components/ui/tooltip';
import { LanguageToggle } from '@/components/language-toggle';
import AppearanceToggleDropdown from '@/components/appearance-dropdown';
import { UserMenuContent } from '@/components/user-menu-content';
import { CommandMenu } from '@/components/layout/command-menu';
import { useLanguage } from '@/hooks/use-language';
import { useInitials } from '@/hooks/use-initials';
import usePermissions from '@/hooks/use-permissions';
import { type BreadcrumbItem as BreadcrumbItemType, type Auth, type SharedData } from '@/types';
import {
    Search,
    Bell,
    Check,
    Clock,
    Sparkles,
    Plus,
    Building2,
    Calendar,
    Users,
    FileSpreadsheet,
    Shield,
    CheckCheck,
    Briefcase,
} from 'lucide-react';

interface UnifiedHeaderProps {
    breadcrumbs?: BreadcrumbItemType[];
}

export function UnifiedHeader({ breadcrumbs = [] }: UnifiedHeaderProps) {
    const page = usePage<SharedData>();
    const auth = page.props.auth as Auth;
    const user = auth?.user;
    const currentCompany = user?.activeCompany;
    const { t } = useLanguage();
    const { can } = usePermissions();
    const getInitials = useInitials();
    const [commandOpen, setCommandOpen] = React.useState(false);

    // Notifications state
    const [notifications, setNotifications] = React.useState([
        { id: 1, title: 'Q1 Payroll batch ready for approval', category: 'payroll', time: '10m ago', unread: true },
        { id: 2, title: 'Sarah Johnson submitted annual leave', category: 'leave', time: '35m ago', unread: true },
        { id: 3, title: 'Quarterly compliance check completed', category: 'compliance', time: '2h ago', unread: false },
        { id: 4, title: 'Senior Engineer candidate offer accepted', category: 'recruitment', time: '5h ago', unread: false },
    ]);

    const [activeFilter, setActiveFilter] = React.useState<'all' | 'unread'>('all');

    const unreadCount = notifications.filter((n) => n.unread).length;

    const filteredNotifications = activeFilter === 'all'
        ? notifications
        : notifications.filter((n) => n.unread);

    const markAllAsRead = () => {
        setNotifications((prev) => prev.map((item) => ({ ...item, unread: false })));
    };

    // Keyboard shortcut for Cmd+K / Ctrl+K
    React.useEffect(() => {
        const down = (e: KeyboardEvent) => {
            if (e.key === 'k' && (e.metaKey || e.ctrlKey)) {
                e.preventDefault();
                setCommandOpen((open) => !open);
            }
        };

        document.addEventListener('keydown', down);
        return () => document.removeEventListener('keydown', down);
    }, []);

    const userRole = currentCompany?.myRole || (user?.roles && user.roles.length > 0 ? user.roles[0].name : 'Member');

    return (
        <>
            <header className="sticky top-0 z-30 flex h-14 sm:h-16 shrink-0 items-center justify-between gap-3 border-b border-border/80 bg-background/85 px-4 sm:px-6 backdrop-blur-md transition-all">
                {/* Left: Sidebar trigger, Breadcrumbs & Active Entity */}
                <div className="flex items-center gap-2.5 min-w-0">
                    <TooltipProvider delayDuration={150}>
                        <Tooltip>
                            <TooltipTrigger asChild>
                                <div>
                                    <SidebarTrigger className="h-8.5 w-8.5 rounded-lg border border-border/70 hover:bg-muted text-muted-foreground hover:text-foreground transition-colors shadow-2xs" />
                                </div>
                            </TooltipTrigger>
                            <TooltipContent side="bottom" align="start">
                                <p className="text-xs">{t('sidebar.toggle', 'Toggle sidebar (⌘B)')}</p>
                            </TooltipContent>
                        </Tooltip>
                    </TooltipProvider>

                    <Separator orientation="vertical" className="h-4 hidden sm:block bg-border/70" />

                    {/* Active Organization pill for quick context */}
                    {/* {currentCompany && (
                        <div className="hidden lg:flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-secondary/80 text-[11px] font-semibold text-secondary-foreground border border-border/80 max-w-[200px] truncate shadow-2xs">
                            <Building2 className="h-3.5 w-3.5 text-muted-foreground shrink-0" />
                            <span className="truncate">{currentCompany.name}</span>
                        </div>
                    )} */}

                    {/* <div className="hidden sm:flex items-center min-w-0">
                        <Breadcrumbs breadcrumbs={breadcrumbs} />
                    </div> */}
                </div>

                {/* Center: Omni-Search Bar (Cmd + K) */}
                <div className="flex-1 max-w-md mx-2">
                    <Button
                        variant="outline"
                        onClick={() => setCommandOpen(true)}
                        className="w-full justify-between h-9 px-3 rounded-lg border-border/80 bg-muted/30 hover:bg-muted/70 text-muted-foreground hover:text-foreground text-xs sm:text-sm font-normal shadow-2xs transition-all group"
                    >
                        <div className="flex items-center gap-2 truncate">
                            <Search className="h-3.5 w-3.5 sm:h-4 sm:w-4 shrink-0 text-muted-foreground group-hover:text-foreground transition-colors" />
                            <span className="truncate">
                                {t('command.searchPlaceholder', 'Search employees, teams, policies...')}
                            </span>
                        </div>
                        <kbd className="pointer-events-none hidden md:inline-flex h-5 select-none items-center gap-0.5 rounded border border-border/80 bg-background px-1.5 font-mono text-[10px] font-medium text-muted-foreground shadow-2xs">
                            <span className="text-xs">⌘</span>K
                        </kbd>
                    </Button>
                </div>

                {/* Right: Quick Action, Notifications, Language, Theme & User */}
                <div className="flex items-center gap-1.5 sm:gap-2 shrink-0">
                    {/* Quick Create Action Menu (Role-aware) */}
                    <DropdownMenu>
                        <DropdownMenuTrigger asChild>
                            <Button
                                size="sm"
                                className="hidden md:inline-flex items-center gap-1.5 h-8.5 px-3 rounded-lg font-semibold text-xs shadow-xs"
                            >
                                <Plus className="h-3.5 w-3.5" />
                                <span>{t('common.quickAction', 'Quick Action')}</span>
                            </Button>
                        </DropdownMenuTrigger>
                        <DropdownMenuContent align="end" className="w-56 p-1.5 rounded-xl shadow-xl border-border/80">
                            <DropdownMenuLabel className="text-[10px] uppercase font-bold tracking-wider text-muted-foreground px-2 py-1">
                                Enterprise Actions
                            </DropdownMenuLabel>

                            {can('employees.create') && (
                                <DropdownMenuItem
                                    className="cursor-pointer text-xs flex items-center gap-2 p-2 rounded-lg"
                                    onClick={() => router.visit(route('dashboard.employees.create'))}
                                >
                                    <Users className="h-3.5 w-3.5 text-primary" />
                                    <span>Add New Employee</span>
                                </DropdownMenuItem>
                            )}

                            {can('job-requisitions.create') && (
                                <DropdownMenuItem
                                    className="cursor-pointer text-xs flex items-center gap-2 p-2 rounded-lg"
                                    onClick={() => router.visit(route('dashboard.job-requisitions.create'))}
                                >
                                    <FileSpreadsheet className="h-3.5 w-3.5 text-emerald-600" />
                                    <span>New Job Requisition</span>
                                </DropdownMenuItem>
                            )}

                            <DropdownMenuItem
                                className="cursor-pointer text-xs flex items-center gap-2 p-2 rounded-lg"
                                onClick={() => router.visit(route('dashboard.my-leaves.index'))}
                            >
                                <Calendar className="h-3.5 w-3.5 text-amber-600" />
                                <span>Request Time Off</span>
                            </DropdownMenuItem>

                            {can('approval-policies.view') && (
                                <DropdownMenuItem
                                    className="cursor-pointer text-xs flex items-center gap-2 p-2 rounded-lg"
                                    onClick={() => router.visit(route('dashboard.approval-policies.index'))}
                                >
                                    <CheckCheck className="h-3.5 w-3.5 text-blue-600" />
                                    <span>Approval Policies</span>
                                </DropdownMenuItem>
                            )}
                        </DropdownMenuContent>
                    </DropdownMenu>

                    {/* Language Switcher */}
                    <LanguageToggle />

                    {/* Theme Toggle */}
                    <AppearanceToggleDropdown />

                    {/* Notifications Dropdown */}
                    <DropdownMenu>
                        <DropdownMenuTrigger asChild>
                            <Button
                                variant="ghost"
                                size="icon"
                                className="relative h-8.5 w-8.5 rounded-lg hover:bg-muted text-muted-foreground hover:text-foreground transition-colors"
                            >
                                <Bell className="h-4 w-4" />
                                {unreadCount > 0 && (
                                    <span className="absolute top-1.5 right-1.5 flex h-2 w-2">
                                        <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-primary opacity-75"></span>
                                        <span className="relative inline-flex rounded-full h-2 w-2 bg-primary"></span>
                                    </span>
                                )}
                                <span className="sr-only">Notifications</span>
                            </Button>
                        </DropdownMenuTrigger>
                        <DropdownMenuContent align="end" className="w-84 p-0 shadow-xl border-border/80 rounded-xl">
                            <div className="flex items-center justify-between p-3.5 border-b border-border/60 bg-muted/20">
                                <div className="flex items-center gap-2">
                                    <span className="font-bold text-sm text-foreground">
                                        {t('notifications.title', 'Notifications')}
                                    </span>
                                    {unreadCount > 0 && (
                                        <Badge className="text-[10px] px-1.5 py-0 h-5 font-semibold rounded-full bg-primary text-primary-foreground">
                                            {unreadCount} {t('notifications.new', 'new')}
                                        </Badge>
                                    )}
                                </div>
                                {unreadCount > 0 && (
                                    <Button
                                        variant="ghost"
                                        size="sm"
                                        onClick={markAllAsRead}
                                        className="h-7 text-xs text-muted-foreground hover:text-primary px-2"
                                    >
                                        <Check className="h-3.5 w-3.5 mr-1" />
                                        {t('notifications.markRead', 'Mark read')}
                                    </Button>
                                )}
                            </div>

                            {/* Filter Bar */}
                            <div className="flex gap-1 p-2 border-b border-border/40 text-xs">
                                <button
                                    onClick={() => setActiveFilter('all')}
                                    className={`px-2.5 py-1 rounded-md font-medium transition-colors ${activeFilter === 'all'
                                        ? 'bg-muted text-foreground'
                                        : 'text-muted-foreground hover:text-foreground'
                                        }`}
                                >
                                    All
                                </button>
                                <button
                                    onClick={() => setActiveFilter('unread')}
                                    className={`px-2.5 py-1 rounded-md font-medium transition-colors ${activeFilter === 'unread'
                                        ? 'bg-muted text-foreground'
                                        : 'text-muted-foreground hover:text-foreground'
                                        }`}
                                >
                                    Unread ({unreadCount})
                                </button>
                            </div>

                            <div className="divide-y divide-border/40 max-h-[320px] overflow-y-auto">
                                {filteredNotifications.length === 0 ? (
                                    <div className="py-8 text-center text-xs text-muted-foreground">
                                        {t('notifications.empty', 'No notifications to display')}
                                    </div>
                                ) : (
                                    filteredNotifications.map((n) => (
                                        <div
                                            key={n.id}
                                            className={`flex items-start gap-3 p-3 text-xs transition-colors hover:bg-muted/50 ${n.unread ? 'bg-primary/5' : ''
                                                }`}
                                        >
                                            <div className="mt-0.5 rounded-full p-1.5 bg-muted text-foreground shrink-0">
                                                <Sparkles className="h-3.5 w-3.5 text-primary" />
                                            </div>
                                            <div className="flex-1 min-w-0">
                                                <p className={`text-foreground leading-snug ${n.unread ? 'font-semibold' : 'font-normal'}`}>
                                                    {n.title}
                                                </p>
                                                <span className="text-[10px] text-muted-foreground flex items-center gap-1 mt-1">
                                                    <Clock className="h-2.5 w-2.5" />
                                                    {n.time}
                                                </span>
                                            </div>
                                            {n.unread && (
                                                <span className="h-1.5 w-1.5 rounded-full bg-primary mt-1.5 shrink-0"></span>
                                            )}
                                        </div>
                                    ))
                                )}
                            </div>
                        </DropdownMenuContent>
                    </DropdownMenu>

                    <Separator orientation="vertical" className="h-4 bg-border/60 mx-0.5 hidden sm:block" />

                    {/* User Profile Pill & Quick Menu */}
                    {user && (
                        <DropdownMenu>
                            <DropdownMenuTrigger asChild>
                                <Button
                                    variant="ghost"
                                    className="relative flex items-center gap-2 h-9 pl-1.5 pr-2.5 rounded-full hover:bg-muted transition-colors border border-transparent hover:border-border/60"
                                >
                                    <Avatar className="h-7 w-7 rounded-full border border-primary/20">
                                        <AvatarImage src={user.avatar} alt={user.name} />
                                        <AvatarFallback className="bg-primary/10 text-primary text-xs font-bold">
                                            {getInitials(user.name)}
                                        </AvatarFallback>
                                    </Avatar>
                                    <div className="hidden lg:flex flex-col text-left leading-tight">
                                        <span className="text-xs font-bold text-foreground max-w-[120px] truncate">
                                            {user.name}
                                        </span>
                                        <span className="text-[10px] text-muted-foreground capitalize truncate">
                                            {userRole}
                                        </span>
                                    </div>
                                </Button>
                            </DropdownMenuTrigger>
                            <DropdownMenuContent className="w-56 rounded-xl shadow-xl border-border/80" align="end">
                                <UserMenuContent user={user} />
                            </DropdownMenuContent>
                        </DropdownMenu>
                    )}
                </div>
            </header>

            {/* Global Command Palette Dialog */}
            <CommandMenu open={commandOpen} onOpenChange={setCommandOpen} />
        </>
    );
}
