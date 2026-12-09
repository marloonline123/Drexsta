import * as React from 'react';
import { router, usePage } from '@inertiajs/react';
import { Button } from '@/components/ui/button';
import {
    DropdownMenu,
    DropdownMenuContent,
    DropdownMenuItem,
    DropdownMenuLabel,
    DropdownMenuSeparator,
    DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu';
import { Avatar, AvatarFallback, AvatarImage } from '@/components/ui/avatar';
import { Badge } from '@/components/ui/badge';
import { Input } from '@/components/ui/input';
import { useSidebar } from '@/components/ui/sidebar';
import { useLanguage } from '@/hooks/use-language';
import { Company } from '@/types/companies';
import { User } from '@/types/user';
import { cn } from '@/lib/utils';
import {
    Building2,
    Check,
    ChevronsUpDown,
    Plus,
    Search,
    Shield,
    Sparkles,
} from 'lucide-react';

interface CompanySwitcherProps {
    className?: string;
}

export function CompanySwitcher({ className = '' }: CompanySwitcherProps) {
    const page = usePage().props;
    const user = (page.auth as { user: User })?.user;
    const sidebarCompanies: Company[] = (page.sidebarCompanies as Company[]) || [];
    const currentCompany = user?.activeCompany;
    const { isMobile, state } = useSidebar();
    const { t } = useLanguage();
    const isCollapsed = state === 'collapsed' && !isMobile;
    const [searchFilter, setSearchFilter] = React.useState('');

    if (!currentCompany) {
        return null;
    }

    const getCompanyInitials = (name: string) => {
        return name
            .split(' ')
            .map((n) => n[0])
            .filter(Boolean)
            .slice(0, 2)
            .join('')
            .toUpperCase() || 'CO';
    };

    const filteredCompanies = sidebarCompanies.filter((c) =>
        c.name.toLowerCase().includes(searchFilter.toLowerCase())
    );

    return (
        <div className={cn('w-full', className)}>
            <DropdownMenu>
                <DropdownMenuTrigger asChild>
                    <Button
                        variant="ghost"
                        size={isCollapsed ? 'icon' : 'default'}
                        className={cn(
                            'w-full justify-start h-13 p-2 rounded-xl transition-all duration-200',
                            'hover:bg-sidebar-accent hover:text-sidebar-accent-foreground',
                            'border border-sidebar-border/80 bg-sidebar/70 backdrop-blur-xs shadow-2xs',
                            isCollapsed && 'h-10 w-10 p-0 justify-center mx-auto'
                        )}
                    >
                        <div className={cn('flex items-center gap-2.5 w-full min-w-0', isCollapsed && 'justify-center')}>
                            <Avatar className="h-8.5 w-8.5 rounded-lg border border-border/80 shrink-0 bg-muted shadow-2xs">
                                <AvatarImage src={currentCompany.logo_url} alt={currentCompany.name} />
                                <AvatarFallback className="bg-foreground text-background font-bold text-xs rounded-lg">
                                    {getCompanyInitials(currentCompany.name)}
                                </AvatarFallback>
                            </Avatar>

                            {!isCollapsed && (
                                <>
                                    <div className="flex-1 text-left min-w-0 leading-tight">
                                        <div className="flex items-center gap-1.5">
                                            <p className="text-xs font-bold text-sidebar-foreground truncate tracking-tight">
                                                {currentCompany.name}
                                            </p>
                                        </div>
                                        <div className="flex items-center gap-1.5 mt-0.5">
                                            <span className="inline-flex items-center px-1.5 py-0.2 rounded text-[10px] font-semibold bg-secondary text-secondary-foreground border border-border/70 capitalize truncate">
                                                {currentCompany.myRole || 'Enterprise'}
                                            </span>
                                            <span className="text-[10px] text-muted-foreground truncate">
                                                • {currentCompany.employees_count ?? 1} members
                                            </span>
                                        </div>
                                    </div>
                                    <ChevronsUpDown className="h-3.5 w-3.5 text-muted-foreground shrink-0 ml-auto opacity-70" />
                                </>
                            )}
                        </div>
                    </Button>
                </DropdownMenuTrigger>

                <DropdownMenuContent
                    className="w-76 p-2 rounded-xl shadow-xl border-border/80"
                    align={isCollapsed ? 'start' : 'start'}
                    side={isCollapsed ? 'right' : 'bottom'}
                    sideOffset={8}
                >
                    <div className="px-2 py-1.5 flex items-center justify-between">
                        <div>
                            <p className="text-xs font-bold text-foreground">
                                {t('company.switchWorkspace', 'Enterprise Workspaces')}
                            </p>
                            <p className="text-[10px] text-muted-foreground">
                                {sidebarCompanies.length} available entities
                            </p>
                        </div>
                        <Badge variant="outline" className="text-[10px] font-medium">
                            Multi-Tenant
                        </Badge>
                    </div>

                    {sidebarCompanies.length > 4 && (
                        <div className="px-1.5 py-1">
                            <div className="relative">
                                <Search className="absolute left-2.5 top-1/2 -translate-y-1/2 h-3.5 w-3.5 text-muted-foreground" />
                                <Input
                                    value={searchFilter}
                                    onChange={(e) => setSearchFilter(e.target.value)}
                                    placeholder={t('common.search', 'Filter companies...')}
                                    className="h-8 pl-8 text-xs bg-muted/40"
                                />
                            </div>
                        </div>
                    )}

                    <DropdownMenuSeparator className="my-1.5" />

                    <div className="space-y-1 max-h-56 overflow-y-auto pr-0.5">
                        {filteredCompanies.map((company) => {
                            const isCurrent = company.id === currentCompany.id;
                            return (
                                <DropdownMenuItem
                                    key={company.id}
                                    className={cn(
                                        'flex items-center gap-3 p-2 rounded-lg cursor-pointer transition-all',
                                        isCurrent
                                            ? 'bg-secondary text-foreground font-semibold border border-border/80'
                                            : 'hover:bg-muted/60 text-foreground'
                                    )}
                                    onClick={() =>
                                        router.post(
                                            route('select-company.save', company.slug),
                                            {},
                                            { preserveScroll: true }
                                        )
                                    }
                                >
                                    <Avatar className="h-7.5 w-7.5 rounded-md border border-border/70 shrink-0">
                                        <AvatarImage src={company.logo_url} alt={company.name} />
                                        <AvatarFallback className="bg-muted text-foreground text-[10px] font-bold rounded-md">
                                            {getCompanyInitials(company.name)}
                                        </AvatarFallback>
                                    </Avatar>

                                    <div className="flex-1 min-w-0 text-left">
                                        <p className="text-xs font-medium truncate leading-tight">
                                            {company.name}
                                        </p>
                                        <p className="text-[10px] text-muted-foreground capitalize mt-0.5">
                                            {company.myRole || 'Member'}
                                        </p>
                                    </div>

                                    {isCurrent && (
                                        <Check className="h-4 w-4 text-foreground shrink-0 ml-1" />
                                    )}
                                </DropdownMenuItem>
                            );
                        })}
                    </div>

                    <DropdownMenuSeparator className="my-1.5" />

                    <DropdownMenuItem
                        className="flex items-center gap-2 p-2 rounded-lg cursor-pointer text-xs font-medium text-muted-foreground hover:text-foreground hover:bg-muted/60"
                        onClick={() => router.visit(route('dashboard.companies.index'))}
                    >
                        <Building2 className="h-4 w-4 text-muted-foreground" />
                        <span>{t('company.manageAll', 'Organization Directory & Subsidiaries')}</span>
                    </DropdownMenuItem>
                </DropdownMenuContent>
            </DropdownMenu>
        </div>
    );
}
