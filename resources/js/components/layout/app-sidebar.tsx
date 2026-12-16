import { NavMain } from '@/components/layout/nav-main';
import { CompanySwitcher } from '@/components/companies/company-switcher';
import {
    Sidebar,
    SidebarContent,
    SidebarFooter,
    SidebarHeader,
    SidebarMenu,
    SidebarMenuButton,
    SidebarMenuItem,
    SidebarRail,
    useSidebar,
} from '@/components/ui/sidebar';
import { useLanguage } from '@/hooks/use-language';
import { type Auth, type PageProps } from '@/types';
import { Link, usePage } from '@inertiajs/react';
import AppLogo from '@/components/app-logo';

export function AppSidebar() {
    const { isRTL } = useLanguage();
    const { state } = useSidebar();
    const { auth } = usePage<PageProps>().props;
    const isSystemAdmin = Boolean((auth as Auth)?.user?.is_system_admin);
    const isCollapsed = state === 'collapsed';

    return (
        <Sidebar collapsible="icon" variant="inset" side={isRTL ? 'right' : 'left'}>
            <SidebarHeader className="p-3 gap-3 border-b border-sidebar-border/70">
                <SidebarMenu>
                    <SidebarMenuItem>
                        <SidebarMenuButton size="lg" asChild className="hover:bg-sidebar-accent/50 rounded-xl transition-all">
                            <Link href="/dashboard" prefetch>
                                <AppLogo />
                            </Link>
                        </SidebarMenuButton>
                    </SidebarMenuItem>
                </SidebarMenu>

                {/* Company & Subsidiary Switcher (hidden for System Admin) */}
                {!isSystemAdmin && <CompanySwitcher />}
            </SidebarHeader>

            <SidebarContent className="px-1.5 overflow-y-auto">
                <NavMain />
            </SidebarContent>

            <SidebarFooter className="p-2.5 border-t border-sidebar-border/70 space-y-2">
                {/* Enterprise Security Pill (when expanded) */}
                {/* {!isCollapsed && (
                    <div className="flex items-center justify-between px-2.5 py-1.5 rounded-lg bg-sidebar-accent/50 text-[10px] text-muted-foreground border border-sidebar-border/40">
                        <span className="flex items-center gap-1.5 font-medium">
                            <ShieldCheck className="h-3.5 w-3.5 text-muted-foreground" />
                            Enterprise Cloud
                        </span>
                        <span className="font-mono text-[9px] text-emerald-600 dark:text-emerald-400 font-semibold">
                            99.98% SLA
                        </span>
                    </div>
                )}

                <NavUser /> */}
            </SidebarFooter>
            <SidebarRail />
        </Sidebar>
    );
}
