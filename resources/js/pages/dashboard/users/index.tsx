import * as React from 'react';
import { Head, useForm } from '@inertiajs/react';
import AppLayout from '@/layouts/app-layout';
import { PageHeader } from '@/components/layout/page-header';
import Filter from '@/components/shared/filter';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Badge } from '@/components/ui/badge';
import { Switch } from '@/components/ui/switch';
import {
    Dialog,
    DialogContent,
    DialogDescription,
    DialogFooter,
    DialogHeader,
    DialogTitle,
} from '@/components/ui/dialog';
import {
    Table,
    TableBody,
    TableCell,
    TableHead,
    TableHeader,
    TableRow,
} from '@/components/ui/table';
import InputError from '@/components/input-error';
import { useLanguage } from '@/hooks/use-language';
import { Building2, KeyRound, ShieldCheck, UserPlus, Users } from 'lucide-react';

interface ManagedUserItem {
    id: number;
    name: string;
    username: string;
    email: string;
    phone?: string | null;
    is_active: boolean;
    is_system_admin: boolean;
    can_create_company: boolean;
    company_creation_remaining: number | null;
    companies_created_count: number;
    created_at: string | null;
}

interface UsersIndexProps {
    users: {
        data: ManagedUserItem[];
        links: Array<{ url: string | null; label: string; active: boolean }>;
        total: number;
    };
    filters: {
        search: string;
    };
}

export default function UsersIndex({ users }: UsersIndexProps) {
    const { t } = useLanguage();
    const [createOpen, setCreateOpen] = React.useState(false);
    const [quotaUser, setQuotaUser] = React.useState<ManagedUserItem | null>(null);

    const createForm = useForm({
        name: '',
        email: '',
        username: '',
        phone: '',
        password: '',
        can_create_company: true,
        quota_mode: 'limited' as 'unlimited' | 'limited',
        company_creation_limit: '1',
    });

    const quotaForm = useForm({
        can_create_company: false,
        quota_mode: 'limited' as 'unlimited' | 'limited',
        company_creation_limit: '1',
    });

    const openQuotaModal = (user: ManagedUserItem) => {
        setQuotaUser(user);
        quotaForm.setData({
            can_create_company: user.can_create_company,
            quota_mode: user.company_creation_remaining === null ? 'unlimited' : 'limited',
            company_creation_limit: String(
                user.company_creation_remaining !== null && user.company_creation_remaining > 0
                    ? user.company_creation_remaining
                    : 1
            ),
        });
        quotaForm.clearErrors();
    };

    const handleCreateUser = (e: React.FormEvent) => {
        e.preventDefault();
        createForm.post(route('dashboard.users.store'), {
            preserveScroll: true,
            onSuccess: () => {
                setCreateOpen(false);
                createForm.reset();
            },
        });
    };

    const handleUpdateQuota = (e: React.FormEvent) => {
        e.preventDefault();
        if (!quotaUser) return;
        quotaForm.patch(route('dashboard.users.update-company-permission', quotaUser.username), {
            preserveScroll: true,
            onSuccess: () => {
                setQuotaUser(null);
            },
        });
    };

    return (
        <AppLayout>
            <Head title={t('users.pageTitle', 'Users & Company Quotas')} />

            <div className="space-y-6">
                <PageHeader
                    title={t('users.pageTitle', 'Users & Company Creation Quotas')}
                    description={t(
                        'users.pageSubtitle',
                        'Register users and grant them the Create Company permission with an optional count limit.'
                    )}
                >
                    <Button size="sm" onClick={() => setCreateOpen(true)} className="gap-1.5">
                        <UserPlus className="h-4 w-4" />
                        <span>{t('users.registerUser', 'Register User')}</span>
                    </Button>
                </PageHeader>

                <Card className="border-border/80 shadow-xs">
                    <CardHeader className="pb-4 space-y-4">
                        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
                            <div>
                                <CardTitle className="text-base font-bold flex items-center gap-2">
                                    <Users className="h-4 w-4 text-primary" />
                                    {t('users.listTitle', 'Platform Users')} ({users.total})
                                </CardTitle>
                                <CardDescription>
                                    {t(
                                        'users.listSubtitle',
                                        'When a user reaches their company creation limit, the permission is automatically revoked.'
                                    )}
                                </CardDescription>
                            </div>

                            <Filter
                                routeName="dashboard.users.index"
                                className="lg:max-w-xl"
                                fields={{
                                    search: {
                                        type: 'text',
                                        placeholder: t('users.searchPlaceholder', 'Search name, email, or username...'),
                                    },
                                    permission: {
                                        type: 'select',
                                        placeholder: t('users.filterPermission', 'Permission'),
                                        options: [
                                            { value: 'all', label: t('common.all', 'All Users') },
                                            { value: 'can_create', label: t('users.canCreate', 'Can Create') },
                                            { value: 'limited', label: t('users.limitedQuota', 'Limited Quota') },
                                            { value: 'unlimited', label: t('users.unlimited', 'Unlimited') },
                                            { value: 'none', label: t('users.noPermission', 'No Permission') },
                                        ],
                                    },
                                }}
                            />
                        </div>
                    </CardHeader>

                    <CardContent>
                        <Table>
                            <TableHeader>
                                <TableRow>
                                    <TableHead>{t('users.user', 'User')}</TableHead>
                                    <TableHead>{t('users.role', 'Role')}</TableHead>
                                    <TableHead>{t('users.createCompanyPermission', 'Create Company Permission')}</TableHead>
                                    <TableHead>{t('users.companiesCreated', 'Created')}</TableHead>
                                    <TableHead className="text-right">{t('common.actions', 'Actions')}</TableHead>
                                </TableRow>
                            </TableHeader>
                            <TableBody>
                                {users.data.length === 0 ? (
                                    <TableRow>
                                        <TableCell colSpan={5} className="text-center py-8 text-muted-foreground">
                                            {t('users.empty', 'No users found.')}
                                        </TableCell>
                                    </TableRow>
                                ) : (
                                    users.data.map((u) => (
                                        <TableRow key={u.id}>
                                            <TableCell>
                                                <div>
                                                    <p className="font-semibold text-sm text-foreground">{u.name}</p>
                                                    <p className="text-xs text-muted-foreground">
                                                        {u.email} • @{u.username}
                                                    </p>
                                                </div>
                                            </TableCell>
                                            <TableCell>
                                                {u.is_system_admin ? (
                                                    <Badge variant="secondary" className="gap-1 bg-primary/10 text-primary">
                                                        <ShieldCheck className="h-3 w-3" />
                                                        System Admin
                                                    </Badge>
                                                ) : (
                                                    <Badge variant="outline">Standard User</Badge>
                                                )}
                                            </TableCell>
                                            <TableCell>
                                                {u.can_create_company ? (
                                                    <Badge
                                                        variant="secondary"
                                                        className="gap-1 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400"
                                                    >
                                                        <KeyRound className="h-3 w-3" />
                                                        {u.company_creation_remaining === null
                                                            ? t('users.unlimitedQuota', 'Unlimited')
                                                            : `${u.company_creation_remaining} ${t('users.remaining', 'remaining')}`}
                                                    </Badge>
                                                ) : (
                                                    <Badge variant="outline" className="text-muted-foreground">
                                                        {t('users.noPermission', 'Revoked / None')}
                                                    </Badge>
                                                )}
                                            </TableCell>
                                            <TableCell>
                                                <span className="inline-flex items-center gap-1 text-xs text-muted-foreground">
                                                    <Building2 className="h-3.5 w-3.5" />
                                                    {u.companies_created_count}
                                                </span>
                                            </TableCell>
                                            <TableCell className="text-right">
                                                {!u.is_system_admin && (
                                                    <Button
                                                        type="button"
                                                        variant="outline"
                                                        size="sm"
                                                        onClick={() => openQuotaModal(u)}
                                                        className="h-8 text-xs gap-1.5"
                                                    >
                                                        <KeyRound className="h-3.5 w-3.5" />
                                                        <span>{t('users.managePermission', 'Manage Permission')}</span>
                                                    </Button>
                                                )}
                                            </TableCell>
                                        </TableRow>
                                    ))
                                )}
                            </TableBody>
                        </Table>
                    </CardContent>
                </Card>
            </div>

            {/* Register New User Modal */}
            <Dialog open={createOpen} onOpenChange={setCreateOpen}>
                <DialogContent className="sm:max-w-md">
                    <DialogHeader>
                        <DialogTitle>{t('users.registerUser', 'Register New User')}</DialogTitle>
                        <DialogDescription>
                            {t(
                                'users.registerUserDesc',
                                'Create a user account and optionally grant the Create Company permission with a specific count.'
                            )}
                        </DialogDescription>
                    </DialogHeader>

                    <form onSubmit={handleCreateUser} className="space-y-4">
                        <div className="space-y-1.5">
                            <Label htmlFor="reg-name">{t('common.name', 'Full Name')}</Label>
                            <Input
                                id="reg-name"
                                value={createForm.data.name}
                                onChange={(e) => createForm.setData('name', e.target.value)}
                                required
                            />
                            <InputError message={createForm.errors.name} />
                        </div>

                        <div className="space-y-1.5">
                            <Label htmlFor="reg-email">{t('common.email', 'Email Address')}</Label>
                            <Input
                                id="reg-email"
                                type="email"
                                value={createForm.data.email}
                                onChange={(e) => createForm.setData('email', e.target.value)}
                                required
                            />
                            <InputError message={createForm.errors.email} />
                        </div>

                        <div className="grid grid-cols-2 gap-3">
                            <div className="space-y-1.5">
                                <Label htmlFor="reg-username">{t('users.username', 'Username (Optional)')}</Label>
                                <Input
                                    id="reg-username"
                                    value={createForm.data.username}
                                    onChange={(e) => createForm.setData('username', e.target.value)}
                                />
                                <InputError message={createForm.errors.username} />
                            </div>
                            <div className="space-y-1.5">
                                <Label htmlFor="reg-phone">{t('common.phone', 'Phone (Optional)')}</Label>
                                <Input
                                    id="reg-phone"
                                    value={createForm.data.phone}
                                    onChange={(e) => createForm.setData('phone', e.target.value)}
                                />
                                <InputError message={createForm.errors.phone} />
                            </div>
                        </div>

                        <div className="space-y-1.5">
                            <Label htmlFor="reg-password">{t('common.password', 'Password')}</Label>
                            <Input
                                id="reg-password"
                                type="password"
                                value={createForm.data.password}
                                onChange={(e) => createForm.setData('password', e.target.value)}
                                required
                            />
                            <InputError message={createForm.errors.password} />
                        </div>

                        <div className="p-3.5 rounded-xl border border-border/80 bg-muted/20 space-y-3">
                            <div className="flex items-center justify-between gap-2">
                                <div>
                                    <Label className="text-sm font-semibold">
                                        {t('users.grantCreateCompany', 'Grant Create Company Permission')}
                                    </Label>
                                    <p className="text-xs text-muted-foreground">
                                        {t('users.onlyPermissionHint', 'Only companies.create is granted.')}
                                    </p>
                                </div>
                                <Switch
                                    checked={createForm.data.can_create_company}
                                    onCheckedChange={(checked) => createForm.setData('can_create_company', checked)}
                                />
                            </div>

                            {createForm.data.can_create_company && (
                                <div className="space-y-2.5 pt-2 border-t border-border/60">
                                    <div className="flex items-center gap-4 text-xs">
                                        <label className="flex items-center gap-1.5 cursor-pointer">
                                            <input
                                                type="radio"
                                                name="create-quota-mode"
                                                checked={createForm.data.quota_mode === 'limited'}
                                                onChange={() => createForm.setData('quota_mode', 'limited')}
                                            />
                                            <span>{t('users.specificCount', 'Specific Count')}</span>
                                        </label>
                                        <label className="flex items-center gap-1.5 cursor-pointer">
                                            <input
                                                type="radio"
                                                name="create-quota-mode"
                                                checked={createForm.data.quota_mode === 'unlimited'}
                                                onChange={() => createForm.setData('quota_mode', 'unlimited')}
                                            />
                                            <span>{t('users.unlimited', 'Unlimited')}</span>
                                        </label>
                                    </div>

                                    {createForm.data.quota_mode === 'limited' && (
                                        <div className="space-y-1">
                                            <Label htmlFor="reg-limit" className="text-xs">
                                                {t('users.allowedCompaniesCount', 'Allowed Companies Count')}
                                            </Label>
                                            <Input
                                                id="reg-limit"
                                                type="number"
                                                min={1}
                                                max={1000}
                                                value={createForm.data.company_creation_limit}
                                                onChange={(e) =>
                                                    createForm.setData('company_creation_limit', e.target.value)
                                                }
                                                className="h-8 text-sm"
                                            />
                                            <InputError message={createForm.errors.company_creation_limit} />
                                        </div>
                                    )}
                                </div>
                            )}
                        </div>

                        <DialogFooter>
                            <Button type="button" variant="outline" onClick={() => setCreateOpen(false)}>
                                {t('common.cancel', 'Cancel')}
                            </Button>
                            <Button type="submit" disabled={createForm.processing}>
                                {createForm.processing
                                    ? t('common.saving', 'Saving...')
                                    : t('users.registerUser', 'Register User')}
                            </Button>
                        </DialogFooter>
                    </form>
                </DialogContent>
            </Dialog>

            {/* Manage Quota / Permission Modal */}
            <Dialog open={Boolean(quotaUser)} onOpenChange={(open) => !open && setQuotaUser(null)}>
                <DialogContent className="sm:max-w-md">
                    <DialogHeader>
                        <DialogTitle>{t('users.managePermission', 'Manage Create Company Permission')}</DialogTitle>
                        <DialogDescription>
                            {quotaUser ? `${quotaUser.name} (${quotaUser.email})` : ''}
                        </DialogDescription>
                    </DialogHeader>

                    <form onSubmit={handleUpdateQuota} className="space-y-4">
                        <div className="p-3.5 rounded-xl border border-border/80 bg-muted/20 space-y-3">
                            <div className="flex items-center justify-between gap-2">
                                <Label className="text-sm font-semibold">
                                    {t('users.allowCreateCompany', 'Allow Create Company')}
                                </Label>
                                <Switch
                                    checked={quotaForm.data.can_create_company}
                                    onCheckedChange={(checked) => quotaForm.setData('can_create_company', checked)}
                                />
                            </div>

                            {quotaForm.data.can_create_company && (
                                <div className="space-y-2.5 pt-2 border-t border-border/60">
                                    <div className="flex items-center gap-4 text-xs">
                                        <label className="flex items-center gap-1.5 cursor-pointer">
                                            <input
                                                type="radio"
                                                name="edit-quota-mode"
                                                checked={quotaForm.data.quota_mode === 'limited'}
                                                onChange={() => quotaForm.setData('quota_mode', 'limited')}
                                            />
                                            <span>{t('users.specificCount', 'Specific Count')}</span>
                                        </label>
                                        <label className="flex items-center gap-1.5 cursor-pointer">
                                            <input
                                                type="radio"
                                                name="edit-quota-mode"
                                                checked={quotaForm.data.quota_mode === 'unlimited'}
                                                onChange={() => quotaForm.setData('quota_mode', 'unlimited')}
                                            />
                                            <span>{t('users.unlimited', 'Unlimited')}</span>
                                        </label>
                                    </div>

                                    {quotaForm.data.quota_mode === 'limited' && (
                                        <div className="space-y-1">
                                            <Label htmlFor="edit-limit" className="text-xs">
                                                {t('users.remainingCompaniesCount', 'Remaining Companies Allowed')}
                                            </Label>
                                            <Input
                                                id="edit-limit"
                                                type="number"
                                                min={1}
                                                max={1000}
                                                value={quotaForm.data.company_creation_limit}
                                                onChange={(e) =>
                                                    quotaForm.setData('company_creation_limit', e.target.value)
                                                }
                                                className="h-8 text-sm"
                                            />
                                            <InputError message={quotaForm.errors.company_creation_limit} />
                                        </div>
                                    )}
                                </div>
                            )}
                        </div>

                        <DialogFooter>
                            <Button type="button" variant="outline" onClick={() => setQuotaUser(null)}>
                                {t('common.cancel', 'Cancel')}
                            </Button>
                            <Button type="submit" disabled={quotaForm.processing}>
                                {quotaForm.processing
                                    ? t('common.saving', 'Saving...')
                                    : t('common.save', 'Save Changes')}
                            </Button>
                        </DialogFooter>
                    </form>
                </DialogContent>
            </Dialog>
        </AppLayout>
    );
}
