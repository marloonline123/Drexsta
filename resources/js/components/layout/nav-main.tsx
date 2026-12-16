import {
    SidebarGroup,
    SidebarGroupLabel,
    SidebarMenu,
    SidebarMenuButton,
    SidebarMenuItem,
    useSidebar,
} from '@/components/ui/sidebar';
import { type Auth, type NavItemsData, type PageProps } from '@/types';
import { Link, usePage } from '@inertiajs/react';
import { NAV_ITEMS_DATA, SYSTEM_ADMIN_NAV_ITEMS_DATA } from '@/const/nav-items-data';
import usePermissions from '@/hooks/use-permissions';
import useTranslation from '@/hooks/use-translation';
import { cn } from '@/lib/utils';
import { ChevronRight } from 'lucide-react';
import * as React from 'react';

export function NavMain() {
    const page = usePage<PageProps>();
    const user = (page.props.auth as Auth)?.user;
    const isSystemAdmin = Boolean(user?.is_system_admin);
    const navItemsData: NavItemsData = isSystemAdmin ? SYSTEM_ADMIN_NAV_ITEMS_DATA : NAV_ITEMS_DATA;
    if (navItemsData.length === 0) return null;
    const { can } = usePermissions();
    const { translate } = useTranslation();
    const { state } = useSidebar();
    const isCollapsed = state === 'collapsed';

    const currentUrl = page.url;

    return (
        <div className="space-y-5 py-2">
            {navItemsData.map((category) => {
                const visibleItems = category.items.filter(
                    (item) => !item.permission || can(item.permission)
                );

                if (visibleItems.length === 0) return null;

                return (
                    <SidebarGroup key={category.categoryName} className="px-2 py-0">
                        <SidebarGroupLabel className="text-[10px] font-bold tracking-[0.08em] text-muted-foreground/80 uppercase px-2 mb-1.5 flex items-center justify-between select-none">
                            <span className="flex items-center gap-1.5 truncate">
                                {category.categoryIcon && (
                                    <category.categoryIcon className="h-3.5 w-3.5 opacity-70 shrink-0" />
                                )}
                                <span className="truncate">{translate(category.categoryName)}</span>
                            </span>
                        </SidebarGroupLabel>
                        <SidebarMenu className="space-y-0.5">
                            {visibleItems.map((item) => {
                                const isDashboard =
                                    item.href === '/dashboard' ||
                                    item.href === route('dashboard.index');
                                const isActive = isDashboard
                                    ? currentUrl === '/dashboard' ||
                                      currentUrl === route('dashboard.index')
                                    : currentUrl.startsWith(item.href);

                                return (
                                    <SidebarMenuItem key={item.title}>
                                        <SidebarMenuButton
                                            asChild
                                            isActive={isActive}
                                            tooltip={{ children: translate(item.title) }}
                                            className={cn(
                                                'group relative h-9 rounded-lg px-2.5 text-xs font-medium transition-all duration-150',
                                                'text-muted-foreground hover:text-foreground hover:bg-sidebar-accent/70',
                                                isActive &&
                                                    'bg-primary text-primary-foreground font-semibold hover:bg-primary/90 hover:text-primary-foreground shadow-xs'
                                            )}
                                        >
                                            <Link
                                                href={item.href}
                                                prefetch
                                                preserveScroll
                                                className="flex items-center gap-2.5 w-full"
                                            >
                                                {item.icon && (
                                                    <item.icon
                                                        className={cn(
                                                            'h-4 w-4 shrink-0 transition-colors',
                                                            isActive
                                                                ? 'text-primary-foreground'
                                                                : 'text-muted-foreground/80 group-hover:text-foreground'
                                                        )}
                                                    />
                                                )}
                                                <span className="truncate flex-1">{translate(item.title)}</span>
                                            </Link>
                                        </SidebarMenuButton>
                                    </SidebarMenuItem>
                                );
                            })}
                        </SidebarMenu>
                    </SidebarGroup>
                );
            })}
        </div>
    );
}
