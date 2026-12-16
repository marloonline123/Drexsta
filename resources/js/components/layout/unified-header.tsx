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
import NotificationDropdown from './notification-dropdown';
import QuickActions from './quick-actions';
import UserProfileDropdown from './user-profile-dropdown';
import OmniSearchBar from './omni-search-bar';

interface UnifiedHeaderProps {
    breadcrumbs?: BreadcrumbItemType[];
}

export function UnifiedHeader({ breadcrumbs = [] }: UnifiedHeaderProps) {

    const { t } = useLanguage();
    const [commandOpen, setCommandOpen] = React.useState(false);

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
                    <OmniSearchBar setCommandOpen={setCommandOpen} />
                </div>

                {/* Right: Quick Action, Notifications, Language, Theme & User */}
                <div className="flex items-center gap-1.5 sm:gap-2 shrink-0">
                    {/* Quick Create Action Menu (Role-aware) */}
                    <QuickActions />

                    {/* Language Switcher */}
                    <LanguageToggle />

                    {/* Theme Toggle */}
                    <AppearanceToggleDropdown />

                    {/* Notifications Dropdown */}
                    <NotificationDropdown />

                    <Separator orientation="vertical" className="h-4 bg-border/60 mx-0.5 hidden sm:block" />

                    {/* User Profile Pill & Quick Menu */}
                    <UserProfileDropdown />
                </div>
            </header>

            {/* Global Command Palette Dialog */}
            <CommandMenu open={commandOpen} onOpenChange={setCommandOpen} />
        </>
    );
}
