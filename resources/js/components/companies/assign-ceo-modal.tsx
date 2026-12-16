import * as React from 'react';
import { useForm } from '@inertiajs/react';
import {
    Dialog,
    DialogContent,
    DialogDescription,
    DialogFooter,
    DialogHeader,
    DialogTitle,
} from '@/components/ui/dialog';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import InputError from '@/components/input-error';
import { useLanguage } from '@/hooks/use-language';
import { cn } from '@/lib/utils';
import {
    type AssignableUserOption,
    type Company,
    type CompanyCeoDetails,
} from '@/types/companies';
import { Check, Crown, Search, UserCheck, UserPlus } from 'lucide-react';

interface AssignCeoModalProps {
    company: Company;
    currentCeo?: CompanyCeoDetails | null;
    availableUsers: AssignableUserOption[];
    open: boolean;
    onOpenChange: (open: boolean) => void;
}

type AssignCeoForm = {
    mode: 'existing' | 'create';
    user_id: number | '';
    name: string;
    email: string;
    username: string;
    phone: string;
    password: string;
};

export default function AssignCeoModal({
    company,
    currentCeo,
    availableUsers,
    open,
    onOpenChange,
}: AssignCeoModalProps) {
    const { t } = useLanguage();
    const [searchQuery, setSearchQuery] = React.useState('');

    const form = useForm<AssignCeoForm>({
        mode: availableUsers.length > 0 ? 'existing' : 'create',
        user_id: currentCeo?.id ?? (availableUsers[0]?.id ?? ''),
        name: '',
        email: '',
        username: '',
        phone: '',
        password: '',
    });

    React.useEffect(() => {
        if (open) {
            form.setData((prev) => ({
                ...prev,
                mode: availableUsers.length > 0 ? 'existing' : 'create',
                user_id: currentCeo?.id ?? (availableUsers[0]?.id ?? ''),
            }));
            form.clearErrors();
            setSearchQuery('');
        }
    }, [open, currentCeo?.id, availableUsers]);

    const filteredUsers = React.useMemo(() => {
        const q = searchQuery.trim().toLowerCase();
        if (!q) return availableUsers;
        return availableUsers.filter(
            (u) =>
                u.name.toLowerCase().includes(q) ||
                u.email.toLowerCase().includes(q) ||
                u.username.toLowerCase().includes(q)
        );
    }, [availableUsers, searchQuery]);

    const handleSubmit = (e: React.FormEvent) => {
        e.preventDefault();
        form.post(route('dashboard.companies.assign-ceo', company.slug), {
            preserveScroll: true,
            onSuccess: () => {
                onOpenChange(false);
                form.reset('name', 'email', 'username', 'phone', 'password');
            },
        });
    };

    return (
        <Dialog open={open} onOpenChange={onOpenChange}>
            <DialogContent className="sm:max-w-lg">
                <DialogHeader>
                    <DialogTitle className="flex items-center gap-2">
                        <Crown className="h-5 w-5 text-primary" />
                        {currentCeo
                            ? t('companies.changeCeoTitle', 'Assign New CEO / Owner')
                            : t('companies.assignCeoTitle', 'Assign Company CEO / Owner')}
                    </DialogTitle>
                    <DialogDescription>
                        {t(
                            'companies.assignCeoDesc',
                            `Select an existing user or create a new executive account to hold the CEO role for ${company.name}.`
                        )}
                    </DialogDescription>
                </DialogHeader>

                <form onSubmit={handleSubmit} className="space-y-4">
                    {/* Mode Switcher */}
                    <div className="grid grid-cols-2 gap-2 p-1 rounded-xl bg-muted/60 border border-border/70">
                        <button
                            type="button"
                            onClick={() => form.setData('mode', 'existing')}
                            className={cn(
                                'flex items-center justify-center gap-2 h-9 rounded-lg text-xs font-semibold transition-all',
                                form.data.mode === 'existing'
                                    ? 'bg-background text-foreground shadow-2xs border border-border/60'
                                    : 'text-muted-foreground hover:text-foreground'
                            )}
                        >
                            <UserCheck className="h-3.5 w-3.5" />
                            <span>{t('onboarding.step6.selectExisting', 'Select Existing User')}</span>
                        </button>
                        <button
                            type="button"
                            onClick={() => form.setData('mode', 'create')}
                            className={cn(
                                'flex items-center justify-center gap-2 h-9 rounded-lg text-xs font-semibold transition-all',
                                form.data.mode === 'create'
                                    ? 'bg-background text-foreground shadow-2xs border border-border/60'
                                    : 'text-muted-foreground hover:text-foreground'
                            )}
                        >
                            <UserPlus className="h-3.5 w-3.5" />
                            <span>{t('onboarding.step6.createNew', 'Create New User')}</span>
                        </button>
                    </div>

                    {form.data.mode === 'existing' ? (
                        <div className="space-y-3">
                            <div className="relative flex items-center">
                                <Search className="pointer-events-none absolute start-3 top-1/2 -translate-y-1/2 h-4 w-4 text-muted-foreground" />
                                <Input
                                    value={searchQuery}
                                    onChange={(e) => setSearchQuery(e.target.value)}
                                    placeholder={t(
                                        'onboarding.step6.searchUsers',
                                        'Search users by name, username, or email...'
                                    )}
                                    className="mt-0 h-9 ps-9 text-sm"
                                />
                            </div>

                            <div className="max-h-60 overflow-y-auto space-y-1.5 rounded-xl border border-border/80 p-2 bg-muted/20">
                                {filteredUsers.length === 0 ? (
                                    <p className="text-xs text-muted-foreground text-center py-6">
                                        {t('users.empty', 'No matching users found.')}
                                    </p>
                                ) : (
                                    filteredUsers.map((u) => {
                                        const isSelected = Number(form.data.user_id) === u.id;
                                        const isCurrent = currentCeo?.id === u.id;
                                        return (
                                            <button
                                                key={u.id}
                                                type="button"
                                                onClick={() => form.setData('user_id', u.id)}
                                                className={cn(
                                                    'w-full flex items-center justify-between gap-3 p-2.5 rounded-lg text-start transition-colors border',
                                                    isSelected
                                                        ? 'bg-primary/10 border-primary/40 text-foreground'
                                                        : 'bg-background hover:bg-muted/60 border-border/60'
                                                )}
                                            >
                                                <div className="min-w-0">
                                                    <div className="flex items-center gap-2">
                                                        <p className="text-sm font-semibold truncate">{u.name}</p>
                                                        {isCurrent && (
                                                            <span className="text-[10px] font-semibold px-1.5 py-0.5 rounded bg-amber-500/15 text-amber-700 dark:text-amber-400">
                                                                {t('companies.currentCeoBadge', 'Current CEO')}
                                                            </span>
                                                        )}
                                                    </div>
                                                    <p className="text-xs text-muted-foreground truncate">
                                                        {u.email} • @{u.username}
                                                    </p>
                                                </div>
                                                {isSelected && (
                                                    <Check className="h-4 w-4 text-primary shrink-0" />
                                                )}
                                            </button>
                                        );
                                    })
                                )}
                            </div>
                            <InputError message={form.errors.user_id} />
                        </div>
                    ) : (
                        <div className="space-y-3">
                            <div className="space-y-1">
                                <Label htmlFor="ceo-name">{t('common.name', 'Full Name')}</Label>
                                <Input
                                    id="ceo-name"
                                    value={form.data.name}
                                    onChange={(e) => form.setData('name', e.target.value)}
                                    required
                                    className="mt-1"
                                />
                                <InputError message={form.errors.name} />
                            </div>

                            <div className="space-y-1">
                                <Label htmlFor="ceo-email">{t('common.email', 'Email Address')}</Label>
                                <Input
                                    id="ceo-email"
                                    type="email"
                                    value={form.data.email}
                                    onChange={(e) => form.setData('email', e.target.value)}
                                    required
                                    className="mt-1"
                                />
                                <InputError message={form.errors.email} />
                            </div>

                            <div className="grid grid-cols-2 gap-3">
                                <div className="space-y-1">
                                    <Label htmlFor="ceo-username">
                                        {t('users.username', 'Username (Optional)')}
                                    </Label>
                                    <Input
                                        id="ceo-username"
                                        value={form.data.username}
                                        onChange={(e) => form.setData('username', e.target.value)}
                                        className="mt-1"
                                    />
                                    <InputError message={form.errors.username} />
                                </div>
                                <div className="space-y-1">
                                    <Label htmlFor="ceo-phone">{t('common.phone', 'Phone (Optional)')}</Label>
                                    <Input
                                        id="ceo-phone"
                                        value={form.data.phone}
                                        onChange={(e) => form.setData('phone', e.target.value)}
                                        className="mt-1"
                                    />
                                    <InputError message={form.errors.phone} />
                                </div>
                            </div>

                            <div className="space-y-1">
                                <Label htmlFor="ceo-password">{t('common.password', 'Password')}</Label>
                                <Input
                                    id="ceo-password"
                                    type="password"
                                    value={form.data.password}
                                    onChange={(e) => form.setData('password', e.target.value)}
                                    required
                                    className="mt-1"
                                />
                                <InputError message={form.errors.password} />
                            </div>
                        </div>
                    )}

                    <DialogFooter>
                        <Button type="button" variant="outline" onClick={() => onOpenChange(false)}>
                            {t('common.cancel', 'Cancel')}
                        </Button>
                        <Button
                            type="submit"
                            disabled={
                                form.processing ||
                                (form.data.mode === 'existing' && !form.data.user_id)
                            }
                            className="gap-1.5"
                        >
                            <Crown className="h-4 w-4" />
                            <span>
                                {form.processing
                                    ? t('common.saving', 'Saving...')
                                    : t('companies.confirmAssignCeo', 'Assign CEO / Owner')}
                            </span>
                        </Button>
                    </DialogFooter>
                </form>
            </DialogContent>
        </Dialog>
    );
}
