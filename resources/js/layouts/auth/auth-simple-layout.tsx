import AppLogoIcon from '@/components/app-logo-icon';
import { Link } from '@inertiajs/react';
import { type PropsWithChildren } from 'react';
import { ShieldCheck } from 'lucide-react';

interface AuthLayoutProps {
    name?: string;
    title?: string;
    description?: string;
}

export default function AuthSimpleLayout({ children, title, description }: PropsWithChildren<AuthLayoutProps>) {
    return (
        <div className="flex min-h-svh flex-col items-center justify-center gap-6 bg-background p-6 md:p-10 antialiased selection:bg-primary/15 selection:text-primary">
            <div className="w-full max-w-sm sm:max-w-md">
                <div className="flex flex-col gap-8">
                    {/* Brand Header */}
                    <div className="flex flex-col items-center gap-3 text-center">
                        <Link href={route('home')} className="flex flex-col items-center gap-2 group">
                            <div className="flex h-11 w-11 items-center justify-center rounded-xl bg-primary text-primary-foreground shadow-sm transition-transform duration-200 group-hover:scale-105">
                                <AppLogoIcon className="size-6 fill-current text-primary-foreground" />
                            </div>
                            <div className="flex items-center gap-1.5 mt-1">
                                <span className="text-sm font-bold tracking-tight text-foreground">
                                    Drexsta
                                </span>
                                <span className="inline-flex items-center px-1.5 py-0 rounded text-[9px] font-bold bg-primary/10 text-primary uppercase">
                                    Enterprise
                                </span>
                            </div>
                        </Link>

                        <div className="space-y-1 mt-2">
                            <h1 className="text-xl sm:text-2xl font-bold tracking-tight text-foreground">{title}</h1>
                            {description && (
                                <p className="text-xs sm:text-sm text-muted-foreground max-w-xs mx-auto">{description}</p>
                            )}
                        </div>
                    </div>

                    {/* Form Card */}
                    <div className="p-6 sm:p-8 rounded-2xl bg-card border border-border/80 shadow-md">
                        {children}
                    </div>

                    {/* Enterprise Trust Footer */}
                    <div className="flex items-center justify-center gap-2 text-xs text-muted-foreground">
                        <ShieldCheck className="h-4 w-4 text-primary" />
                        <span>Protected by 256-bit Enterprise Encryption</span>
                    </div>
                </div>
            </div>
        </div>
    );
}
