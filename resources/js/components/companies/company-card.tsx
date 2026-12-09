import { Company } from '@/types/companies';
import { Button } from '@/components/ui/button';
import {
    DropdownMenu,
    DropdownMenuContent,
    DropdownMenuItem,
    DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu';
import {
    MoreVertical,
    Edit,
    Trash2,
    Eye,
    MapPin,
    Users,
    Phone,
    Mail,
    Calendar,
    CheckCircle,
    XCircle,
    Clock,
    ArrowRight,
} from 'lucide-react';
import { Avatar, AvatarFallback, AvatarImage } from '@/components/ui/avatar';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import { useState } from 'react';
import { useLanguage } from '@/hooks/use-language';
import { router } from '@inertiajs/react';
import DeleteCompanyModal from './delete-company-modal';
import usePermissions from '@/hooks/use-permissions';
import { cn } from '@/lib/utils';

export default function CompanyCard({ company }: { company: Company }) {
    const [showDeleteModal, setShowDeleteModal] = useState<boolean>(false);
    const { t, isRTL } = useLanguage();
    const { can } = usePermissions();

    const isOnboardingIncomplete = company.is_onboarding_complete === false;
    const savedStep = company.onboarding_step ?? 2;
    const canEditOrResume =
        can('companies.edit') || (isOnboardingIncomplete && can('companies.create'));

    const getStatusBadge = (isActive: boolean) => {
        return isActive ? (
            <Badge className="bg-emerald-500/10 text-emerald-700 dark:text-emerald-400 border border-emerald-500/20 hover:bg-emerald-500/15">
                <CheckCircle className="h-3 w-3 mr-1" />
                {t('companies.active', 'Active')}
            </Badge>
        ) : (
            <Badge className="bg-rose-500/10 text-rose-700 dark:text-rose-400 border border-rose-500/20 hover:bg-rose-500/15">
                <XCircle className="h-3 w-3 mr-1" />
                {t('companies.inactive', 'Inactive')}
            </Badge>
        );
    };

    const handleEditOrResume = () => {
        if (isOnboardingIncomplete) {
            router.visit(route('companies.onboarding.show', { company: company.slug }));
            return;
        }
        router.visit(route('dashboard.companies.edit', company.slug));
    };

    return (
        <Card
            className={cn(
                'hover:shadow-md transition-all flex flex-col justify-between rounded-xl',
                isOnboardingIncomplete && 'border-amber-500/40 bg-amber-500/[0.02]'
            )}
        >
            <div>
                <CardHeader className="pb-2 space-y-2.5">
                    <div className="flex items-start justify-between gap-2">
                        <div className="flex items-center gap-3 min-w-0">
                            <Avatar className="h-11 w-11 rounded-xl border border-border/70 shrink-0">
                                <AvatarImage
                                    src={company.logo_url || ''}
                                    className="object-cover"
                                    alt={company.name}
                                />
                                <AvatarFallback className="bg-secondary text-foreground font-bold rounded-xl text-xs">
                                    {company.name
                                        .split(' ')
                                        .map((n) => n[0])
                                        .filter(Boolean)
                                        .slice(0, 2)
                                        .join('')
                                        .toUpperCase()}
                                </AvatarFallback>
                            </Avatar>
                            <div className="min-w-0">
                                <CardTitle className="text-base font-bold truncate">{company.name}</CardTitle>
                                <p className="text-xs text-muted-foreground truncate">{company.industry}</p>
                            </div>
                        </div>

                        <DropdownMenu>
                            <DropdownMenuTrigger asChild>
                                <Button variant="ghost" size="icon" className="h-8 w-8 shrink-0">
                                    <MoreVertical className="h-4 w-4" />
                                </Button>
                            </DropdownMenuTrigger>
                            <DropdownMenuContent align="end" className="rounded-xl">
                                {!isOnboardingIncomplete && (
                                    <DropdownMenuItem
                                        onClick={() => router.visit(route('dashboard.companies.show', company.slug))}
                                    >
                                        <Eye className="h-4 w-4 mr-2" />
                                        {t('common.view', 'View')}
                                    </DropdownMenuItem>
                                )}

                                {canEditOrResume && (
                                    <DropdownMenuItem onClick={handleEditOrResume}>
                                        <Edit className="h-4 w-4 mr-2" />
                                        {isOnboardingIncomplete
                                            ? t('companies.continueOnboarding', 'Continue Onboarding')
                                            : t('common.edit', 'Edit')}
                                    </DropdownMenuItem>
                                )}

                                {can('companies.delete') && (
                                    <DropdownMenuItem
                                        onClick={() => setShowDeleteModal(true)}
                                        className="text-destructive"
                                    >
                                        <Trash2 className="h-4 w-4 mr-2" />
                                        {t('common.delete', 'Delete')}
                                    </DropdownMenuItem>
                                )}
                            </DropdownMenuContent>
                        </DropdownMenu>
                    </div>

                    {/* Status & Onboarding Completion Badges */}
                    <div className="flex flex-wrap items-center gap-1.5">
                        {isOnboardingIncomplete ? (
                            <Badge className="bg-amber-500/15 text-amber-800 dark:text-amber-300 border border-amber-500/30 hover:bg-amber-500/20 text-[11px] font-semibold">
                                <Clock className="h-3 w-3 mr-1" />
                                {t('companies.setupIncomplete', 'Onboarding Incomplete')} •{' '}
                                {t('onboarding.stepShort', 'Step')} {savedStep}/6
                            </Badge>
                        ) : (
                            getStatusBadge(company.is_active)
                        )}
                    </div>
                </CardHeader>

                <CardContent className="pt-2">
                    <div className="space-y-2.5 text-xs">
                        <div className="flex items-center gap-2">
                            <Users className="h-3.5 w-3.5 text-muted-foreground shrink-0" />
                            <span>
                                {company.employees_count ?? 0} {t('companies.employeesCount', 'Employees')}
                            </span>
                        </div>
                        {company.email && (
                            <div className="flex items-center gap-2">
                                <Mail className="h-3.5 w-3.5 text-muted-foreground shrink-0" />
                                <span className="truncate">{company.email}</span>
                            </div>
                        )}
                        {company.phone && (
                            <div className="flex items-center gap-2">
                                <Phone className="h-3.5 w-3.5 text-muted-foreground shrink-0" />
                                <span>{company.phone}</span>
                            </div>
                        )}
                        {company.address && (
                            <div className="flex items-center gap-2">
                                <MapPin className="h-3.5 w-3.5 text-muted-foreground shrink-0" />
                                <span className="truncate">{company.address}</span>
                            </div>
                        )}
                        <div className="flex items-center gap-2 text-muted-foreground">
                            <Calendar className="h-3.5 w-3.5 shrink-0" />
                            <span>
                                {t('companies.establishedDate', 'Created')}: {company.established_date}
                            </span>
                        </div>
                    </div>

                    {isOnboardingIncomplete && canEditOrResume && (
                        <div className="mt-4 pt-3 border-t border-border/60">
                            <Button
                                type="button"
                                size="sm"
                                variant="default"
                                onClick={handleEditOrResume}
                                className="w-full h-8.5 text-xs font-semibold gap-1.5"
                            >
                                <span>{t('companies.continueOnboarding', 'Continue Onboarding')}</span>
                                <ArrowRight className={cn('h-3.5 w-3.5', isRTL && 'rotate-180')} />
                            </Button>
                        </div>
                    )}
                </CardContent>
            </div>

            <DeleteCompanyModal
                company={company}
                showDeleteModal={showDeleteModal}
                setShowDeleteModal={setShowDeleteModal}
            />
        </Card>
    );
}
