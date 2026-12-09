import Heading from '@/components/heading';
import { Button } from '@/components/ui/button';
import { Separator } from '@/components/ui/separator';
import { cn } from '@/lib/utils';
import { type NavItem } from '@/types';
import { Link, usePage } from '@inertiajs/react';
import { type PropsWithChildren } from 'react';
import { User, CreditCard, Lock, Palette } from 'lucide-react';

const sidebarNavItems = [
    {
        title: 'Profile Information',
        href: route('dashboard.profile.edit'),
        icon: User,
    },
    {
        title: 'Payment Data',
        href: route('dashboard.profile.payment-data.edit'),
        icon: CreditCard,
    },
    {
        title: 'Password & Security',
        href: route('dashboard.profile.password.edit'),
        icon: Lock,
    },
    {
        title: 'Display & Appearance',
        href: route('dashboard.profile.appearance'),
        icon: Palette,
    },
];

export default function ProfileLayout({ children }: PropsWithChildren) {
    const page = usePage();
    const currentUrl = page.url;

    return (
        <div className="space-y-6">
            <div className="pb-4 border-b border-border/70">
                <h1 className="text-2xl sm:text-3xl font-extrabold tracking-tight text-foreground">
                    Account & Security Settings
                </h1>
                <p className="text-xs sm:text-sm text-muted-foreground mt-1">
                    Manage your personal credentials, disbursal preferences, and display settings.
                </p>
            </div>

            <div className="flex flex-col lg:flex-row gap-8 items-start">
                {/* Navigation Pills */}
                <aside className="w-full lg:w-60 shrink-0">
                    <nav className="flex lg:flex-col gap-1.5 overflow-x-auto pb-2 lg:pb-0">
                        {sidebarNavItems.map((item) => {
                            const isActive = currentUrl.startsWith(item.href) || currentUrl === item.href;
                            const Icon = item.icon;

                            return (
                                <Button
                                    key={item.href}
                                    size="sm"
                                    variant="ghost"
                                    asChild
                                    className={cn(
                                        'justify-start h-10 px-3 rounded-xl font-medium text-xs transition-all whitespace-nowrap',
                                        isActive
                                            ? 'bg-primary text-primary-foreground font-semibold shadow-xs hover:bg-primary/95 hover:text-primary-foreground'
                                            : 'text-muted-foreground hover:text-foreground hover:bg-muted/70'
                                    )}
                                >
                                    <Link href={item.href} prefetch className="flex items-center gap-2.5">
                                        <Icon className="h-4 w-4 shrink-0" />
                                        <span>{item.title}</span>
                                    </Link>
                                </Button>
                            );
                        })}
                    </nav>
                </aside>

                {/* Content Area */}
                <div className="flex-1 w-full max-w-3xl">
                    <div className="p-6 sm:p-8 rounded-2xl bg-card border border-border/80 shadow-xs">
                        {children}
                    </div>
                </div>
            </div>
        </div>
    );
}
