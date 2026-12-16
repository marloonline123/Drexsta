import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import { Avatar, AvatarImage, AvatarFallback } from '@/components/ui/avatar';
import { useLanguage } from '@/hooks/use-language';
import AppLayout from '@/layouts/app-layout';
import { type BreadcrumbItem } from '@/types';
import { Head, Link } from '@inertiajs/react';
import {
    Building,
    ArrowLeft,
    Briefcase,
    Crown,
    Edit,
    Mail,
    Network,
    Phone,
    MapPin,
    UserCheck,
    Users,
    Calendar,
    Trash2
} from 'lucide-react';
import {
    type AssignableUserOption,
    type Company,
    type CompanyCeoDetails,
} from '@/types/companies';
import AssignCeoModal from '@/components/companies/assign-ceo-modal';
import DeleteCompanyModal from '@/components/companies/delete-company-modal';
import { useState } from 'react';

interface ShowCompanyProps {
    company: Company;
    ceo?: CompanyCeoDetails | null;
    canAssignCeo?: boolean;
    availableUsers?: AssignableUserOption[];
}

export default function ShowCompany({
    company,
    ceo = null,
    canAssignCeo = false,
    availableUsers = [],
}: ShowCompanyProps) {
    const { t } = useLanguage();
    const [showDeleteModal, setShowDeleteModal] = useState(false);
    const [showAssignCeoModal, setShowAssignCeoModal] = useState(false);
    

    const breadcrumbs: BreadcrumbItem[] = [
        {
            title: t('nav.dashboard'),
            href: route('dashboard.index'),
        },
        {
            title: t('nav.companies'),
            href: route('dashboard.companies.index'),
        },
        {
            title: company.name,
            href: route('dashboard.companies.show', company.slug),
        },
    ];

    return (
        <AppLayout breadcrumbs={breadcrumbs}>
            <Head title={`${company.name} - ${t('companies.companyDetails')}`} />

            <div className={`p-6`}>
                {/* Header */}
                <div className="flex items-center gap-4 mb-6">
                    <Button variant="outline" size="icon" asChild>
                        <Link href={route('dashboard.companies.index')}>
                            <ArrowLeft className="h-4 w-4" />
                        </Link>
                    </Button>
                    <div className="flex-1">
                        <h1 className="text-2xl font-bold flex items-center gap-2">
                            <Building className="h-6 w-6" />
                            {company.name}
                        </h1>
                        <p className="text-muted-foreground">
                            {t('companies.companyDetails')}
                        </p>
                    </div>
                    <div className="flex items-center gap-2">
                        {canAssignCeo && (
                            <Button
                                type="button"
                                variant="default"
                                onClick={() => setShowAssignCeoModal(true)}
                                className="gap-2"
                            >
                                <Crown className="h-4 w-4" />
                                {ceo
                                    ? t('companies.changeCeo', 'Assign New CEO')
                                    : t('companies.assignCeo', 'Assign CEO')}
                            </Button>
                        )}
                        <Button variant="outline" asChild>
                            <Link href={route('dashboard.companies.edit', company.slug)}>
                                <Edit className="h-4 w-4 mr-2" />
                                {t('common.edit')}
                            </Link>
                        </Button>
                        <Button
                            variant="outline"
                            onClick={() => setShowDeleteModal(true)}
                            className="text-destructive hover:text-destructive"
                        >
                            <Trash2 className="h-4 w-4 mr-2" />
                            {t('common.delete')}
                        </Button>
                        {/* <Button variant="outline" size="icon">
                            <Settings className="h-4 w-4" />
                        </Button> */}
                    </div>
                </div>

                <div className="space-y-6">
                    {/* Company Overview */}
                    <Card>
                        <CardHeader>
                            <div className="flex items-center gap-4">
                                <Avatar className="h-16 w-16">
                                    <AvatarImage src={company.logo_url} alt={company.name} />
                                    <AvatarFallback className="bg-primary/10 text-primary text-xl">
                                        {company.name.split(' ').map(n => n[0]).join('').toUpperCase()}
                                    </AvatarFallback>
                                </Avatar>
                                <div className="flex-1">
                                    <CardTitle className="text-xl">{company.name}</CardTitle>
                                    <p className="text-muted-foreground">{company.industry}</p>
                                    <div className="flex items-center gap-2 mt-2">
                                        <Badge variant={company.is_active ? 'default' : 'secondary'} className="capitalize">
                                            {company.is_active ? t('companies.active') : t('companies.inactive')}
                                        </Badge>
                                        <span className="text-sm text-muted-foreground">•</span>
                                        <span className="text-sm text-muted-foreground">
                                            {company.employees_count} {t('companies.employeesCount')}
                                        </span>
                                    </div>
                                </div>
                            </div>
                        </CardHeader>
                        {company.description && (
                            <CardContent>
                                <p className="text-muted-foreground">{company.description}</p>
                            </CardContent>
                        )}
                    </Card>

                    {/* CEO / Executive Owner Details */}
                    <Card>
                        <CardHeader className="flex flex-row items-center justify-between gap-4">
                            <CardTitle className="flex items-center gap-2">
                                <Crown className="h-5 w-5 text-amber-500" />
                                {t('companies.ceoSectionTitle', 'Chief Executive Officer (CEO / Owner)')}
                            </CardTitle>
                            {canAssignCeo && (
                                <Button
                                    type="button"
                                    variant="outline"
                                    size="sm"
                                    onClick={() => setShowAssignCeoModal(true)}
                                    className="gap-1.5"
                                >
                                    <UserCheck className="h-4 w-4" />
                                    <span>
                                        {ceo
                                            ? t('companies.changeCeo', 'Assign New CEO')
                                            : t('companies.assignCeo', 'Assign CEO')}
                                    </span>
                                </Button>
                            )}
                        </CardHeader>
                        <CardContent>
                            {ceo ? (
                                <div className="flex flex-col md:flex-row md:items-center justify-between gap-6">
                                    <div className="flex items-center gap-4">
                                        <Avatar className="h-14 w-14 border border-border/80">
                                            <AvatarImage src={ceo.profile_photo_url ?? undefined} alt={ceo.name} />
                                            <AvatarFallback className="bg-amber-500/10 text-amber-700 dark:text-amber-400 font-bold text-lg">
                                                {ceo.name
                                                    .split(' ')
                                                    .map((n) => n[0])
                                                    .join('')
                                                    .slice(0, 2)
                                                    .toUpperCase()}
                                            </AvatarFallback>
                                        </Avatar>
                                        <div className="space-y-1">
                                            <div className="flex flex-wrap items-center gap-2">
                                                <p className="text-base font-bold text-foreground">{ceo.name}</p>
                                                <Badge variant="secondary" className="gap-1 bg-amber-500/10 text-amber-700 dark:text-amber-400">
                                                    <Crown className="h-3 w-3" />
                                                    CEO / Owner
                                                </Badge>
                                            </div>
                                            <p className="text-sm text-muted-foreground">@{ceo.username}</p>
                                            {(ceo.job_titles.length > 0 || ceo.departments.length > 0) && (
                                                <div className="flex flex-wrap items-center gap-1.5 pt-1">
                                                    {ceo.job_titles.map((title) => (
                                                        <Badge key={title} variant="outline" className="gap-1 text-xs">
                                                            <Briefcase className="h-3 w-3" />
                                                            {title}
                                                        </Badge>
                                                    ))}
                                                    {ceo.departments.map((dept) => (
                                                        <Badge key={dept} variant="outline" className="gap-1 text-xs">
                                                            <Network className="h-3 w-3" />
                                                            {dept}
                                                        </Badge>
                                                    ))}
                                                </div>
                                            )}
                                        </div>
                                    </div>

                                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 text-sm">
                                        <div className="flex items-center gap-2.5">
                                            <Mail className="h-4 w-4 text-muted-foreground shrink-0" />
                                            <div>
                                                <p className="text-xs text-muted-foreground">{t('common.email', 'Email')}</p>
                                                <p className="font-medium text-foreground">{ceo.email}</p>
                                            </div>
                                        </div>
                                        {ceo.phone && (
                                            <div className="flex items-center gap-2.5">
                                                <Phone className="h-4 w-4 text-muted-foreground shrink-0" />
                                                <div>
                                                    <p className="text-xs text-muted-foreground">{t('common.phone', 'Phone')}</p>
                                                    <p className="font-medium text-foreground">{ceo.phone}</p>
                                                </div>
                                            </div>
                                        )}
                                        {ceo.joined_at && (
                                            <div className="flex items-center gap-2.5">
                                                <Calendar className="h-4 w-4 text-muted-foreground shrink-0" />
                                                <div>
                                                    <p className="text-xs text-muted-foreground">{t('companies.joinedAt', 'Assigned / Joined')}</p>
                                                    <p className="font-medium text-foreground">{ceo.joined_at}</p>
                                                </div>
                                            </div>
                                        )}
                                    </div>
                                </div>
                            ) : (
                                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 py-4">
                                    <p className="text-sm text-muted-foreground">
                                        {t('companies.noCeoAssigned', 'No CEO / Owner is currently assigned to this company.')}
                                    </p>
                                    {canAssignCeo && (
                                        <Button
                                            type="button"
                                            size="sm"
                                            onClick={() => setShowAssignCeoModal(true)}
                                            className="gap-1.5 self-start sm:self-auto"
                                        >
                                            <Crown className="h-4 w-4" />
                                            <span>{t('companies.assignCeo', 'Assign CEO')}</span>
                                        </Button>
                                    )}
                                </div>
                            )}
                        </CardContent>
                    </Card>

                    {/* Contact Information */}
                    <Card>
                        <CardHeader>
                            <CardTitle>{t('companies.contactInfo')}</CardTitle>
                        </CardHeader>
                        <CardContent>
                            <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
                                <div className="space-y-4">
                                    {company.email && (
                                        <div className="flex items-center gap-3">
                                            <Mail className="h-5 w-5 text-muted-foreground" />
                                            <div>
                                                <p className="text-sm font-medium">{t('companies.email')}</p>
                                                <p className="text-sm text-muted-foreground">{company.email}</p>
                                            </div>
                                        </div>
                                    )}
                                    {company.phone && (
                                        <div className="flex items-center gap-3">
                                            <Phone className="h-5 w-5 text-muted-foreground" />
                                            <div>
                                                <p className="text-sm font-medium">{t('companies.phone')}</p>
                                                <p className="text-sm text-muted-foreground">{company.phone}</p>
                                            </div>
                                        </div>
                                    )}
                                </div>
                                <div className="space-y-4">
                                    {/* {company.website && (
                                        <div className="flex items-center gap-3">
                                            <Globe className="h-5 w-5 text-muted-foreground" />
                                            <div>
                                                <p className="text-sm font-medium">{t('companies.website')}</p>
                                                <p className="text-sm text-muted-foreground">{company.website}</p>
                                            </div>
                                        </div>
                                    )} */}
                                    {company.address && (
                                        <div className="flex items-center gap-3">
                                            <MapPin className="h-5 w-5 text-muted-foreground" />
                                            <div>
                                                <p className="text-sm font-medium">{t('companies.address')}</p>
                                                <p className="text-sm text-muted-foreground">{company.address}</p>
                                            </div>
                                        </div>
                                    )}
                                </div>
                            </div>
                        </CardContent>
                    </Card>

                    {/* Business Information */}
                    <Card>
                        <CardHeader>
                            <CardTitle>{t('companies.businessInfo')}</CardTitle>
                        </CardHeader>
                        <CardContent>
                            <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
                                {/* {company.taxId && (
                                    <div className="flex items-center gap-3">
                                        <FileText className="h-5 w-5 text-muted-foreground" />
                                        <div>
                                            <p className="text-sm font-medium">{t('companies.taxId')}</p>
                                            <p className="text-sm text-muted-foreground">{company.taxId}</p>
                                        </div>
                                    </div>
                                )} */}
                                <div className="flex items-center gap-3">
                                    <Users className="h-5 w-5 text-muted-foreground" />
                                    <div>
                                        <p className="text-sm font-medium">{t('companies.employeesCount')}</p>
                                        <p className="text-sm text-muted-foreground">{company.employees_count}</p>
                                    </div>
                                </div>
                                {company.established_date && (
                                    <div className="flex items-center gap-3">
                                        <Calendar className="h-5 w-5 text-muted-foreground" />
                                        <div>
                                            <p className="text-sm font-medium">{t('companies.establishedDate')}</p>
                                            <p className="text-sm text-muted-foreground">
                                                {new Date(company.established_date).toLocaleDateString()}
                                            </p>
                                        </div>
                                    </div>
                                )}
                            </div>
                        </CardContent>
                    </Card>
                </div>

                {/* Delete Modal */}
                <DeleteCompanyModal company={company} showDeleteModal={showDeleteModal} setShowDeleteModal={setShowDeleteModal} />

                {/* Assign CEO Modal */}
                {canAssignCeo && (
                    <AssignCeoModal
                        company={company}
                        currentCeo={ceo}
                        availableUsers={availableUsers}
                        open={showAssignCeoModal}
                        onOpenChange={setShowAssignCeoModal}
                    />
                )}
            </div>
        </AppLayout>
    );
}