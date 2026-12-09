import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuLabel, DropdownMenuSeparator, DropdownMenuTrigger } from '@/components/ui/dropdown-menu';
import { SidebarMenu, SidebarMenuButton, SidebarMenuItem, useSidebar } from '@/components/ui/sidebar';
import { Avatar, AvatarFallback, AvatarImage } from '@/components/ui/avatar';
import { Badge } from '@/components/ui/badge';
import { useInitials } from '@/hooks/use-initials';
import { useIsMobile } from '@/hooks/use-mobile';
import { type SharedData } from '@/types';
import { Link, usePage } from '@inertiajs/react';
import { ChevronsUpDown, LogOut, Settings, ShieldCheck, User } from 'lucide-react';

export function NavUser() {
    const { auth } = usePage<SharedData>().props;
    const { state } = useSidebar();
    const isMobile = useIsMobile();
    const getInitials = useInitials();
    const isCollapsed = state === 'collapsed' && !isMobile;
    const user = auth.user;

    const roleName = user.roles && user.roles.length > 0 ? user.roles[0].name : 'Executive';

    return (
        <SidebarMenu>
            <SidebarMenuItem>
                <DropdownMenu>
                    <DropdownMenuTrigger asChild>
                        <SidebarMenuButton
                            size="lg"
                            className="group h-13 rounded-xl p-2 transition-all hover:bg-sidebar-accent hover:text-sidebar-accent-foreground data-[state=open]:bg-sidebar-accent border border-sidebar-border/60"
                        >
                            <div className="relative shrink-0">
                                <Avatar className="h-8.5 w-8.5 rounded-lg border border-border/80">
                                    <AvatarImage src={user.avatar} alt={user.name} />
                                    <AvatarFallback className="bg-primary/10 text-primary text-xs font-bold rounded-lg">
                                        {getInitials(user.name)}
                                    </AvatarFallback>
                                </Avatar>
                                <span className="absolute -bottom-0.5 -right-0.5 h-2.5 w-2.5 rounded-full bg-emerald-500 ring-2 ring-background" />
                            </div>

                            {!isCollapsed && (
                                <div className="grid flex-1 text-left leading-tight ml-2.5 min-w-0">
                                    <span className="truncate text-xs font-bold text-sidebar-foreground">
                                        {user.name}
                                    </span>
                                    <div className="flex items-center gap-1 mt-0.5">
                                        <span className="truncate text-[10px] text-muted-foreground capitalize">
                                            {roleName}
                                        </span>
                                        <span className="text-[10px] text-emerald-500 font-semibold">• Active</span>
                                    </div>
                                </div>
                            )}

                            {!isCollapsed && (
                                <ChevronsUpDown className="ml-auto size-3.5 text-muted-foreground opacity-70" />
                            )}
                        </SidebarMenuButton>
                    </DropdownMenuTrigger>
                    <DropdownMenuContent
                        className="w-64 rounded-xl p-1.5 shadow-xl border-border/80"
                        align="end"
                        side={isMobile ? 'bottom' : state === 'collapsed' ? 'left' : 'bottom'}
                        sideOffset={8}
                    >
                        <DropdownMenuLabel className="font-normal p-2">
                            <div className="flex items-center gap-2.5">
                                <Avatar className="h-9 w-9 rounded-lg border border-border/80">
                                    <AvatarImage src={user.avatar} alt={user.name} />
                                    <AvatarFallback className="bg-primary/10 text-primary text-xs font-bold rounded-lg">
                                        {getInitials(user.name)}
                                    </AvatarFallback>
                                </Avatar>
                                <div className="flex flex-col min-w-0">
                                    <span className="text-xs font-bold text-foreground truncate">{user.name}</span>
                                    <span className="text-[11px] text-muted-foreground truncate">{user.email}</span>
                                    <Badge variant="outline" className="w-fit mt-1 text-[9px] px-1.5 py-0 uppercase tracking-wide">
                                        {roleName}
                                    </Badge>
                                </div>
                            </div>
                        </DropdownMenuLabel>
                        <DropdownMenuSeparator className="my-1" />
                        <DropdownMenuItem asChild className="rounded-lg cursor-pointer text-xs">
                            <Link href={route('dashboard.profile.edit')} className="flex items-center gap-2">
                                <User className="h-4 w-4 text-muted-foreground" />
                                <span>Profile & Security</span>
                            </Link>
                        </DropdownMenuItem>
                        <DropdownMenuItem asChild className="rounded-lg cursor-pointer text-xs">
                            <Link href={route('dashboard.profile.appearance')} className="flex items-center gap-2">
                                <Settings className="h-4 w-4 text-muted-foreground" />
                                <span>Display Preferences</span>
                            </Link>
                        </DropdownMenuItem>
                        <DropdownMenuSeparator className="my-1" />
                        <DropdownMenuItem asChild className="rounded-lg cursor-pointer text-xs text-destructive hover:bg-destructive/10">
                            <Link href={route('logout')} method="post" as="button" className="w-full flex items-center gap-2 text-destructive">
                                <LogOut className="h-4 w-4" />
                                <span>Sign Out of Platform</span>
                            </Link>
                        </DropdownMenuItem>
                    </DropdownMenuContent>
                </DropdownMenu>
            </SidebarMenuItem>
        </SidebarMenu>
    );
}
