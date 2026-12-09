import AppLogoIcon from '@/components/app-logo-icon';
import { type SharedData } from '@/types';
import { Link, usePage } from '@inertiajs/react';
import { type PropsWithChildren } from 'react';
import { ShieldCheck, CheckCircle2 } from 'lucide-react';

interface AuthLayoutProps {
    title?: string;
    description?: string;
}

export default function AuthSplitLayout({ children, title, description }: PropsWithChildren<AuthLayoutProps>) {
    const { name, quote } = usePage<SharedData>().props;

    return (
        <div className="relative grid min-h-svh flex-col items-center justify-center lg:max-w-none lg:grid-cols-2 lg:px-0 antialiased selection:bg-primary/15 selection:text-primary">
            {/* Left Hero Pane (Enterprise Branding) */}
            <div className="relative hidden h-full flex-col justify-between p-10 lg:flex bg-primary text-primary-foreground border-r border-sidebar-border overflow-hidden">
                <div className="absolute inset-0 bg-radial from-primary/90 via-primary to-slate-950 opacity-90" />
                
                {/* Brand Header */}
                <div className="relative z-20 flex items-center gap-3">
                    <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-white/10 backdrop-blur-md border border-white/20">
                        <AppLogoIcon className="size-6 fill-current text-white" />
                    </div>
                    <div>
                        <span className="text-base font-bold tracking-tight text-white">{name || 'Drexsta'}</span>
                        <p className="text-[10px] uppercase font-semibold tracking-wider text-white/70">Company Management Platform</p>
                    </div>
                </div>

                {/* Enterprise Highlights */}
                <div className="relative z-20 space-y-6 max-w-md my-auto">
                    <h2 className="text-3xl font-extrabold tracking-tight text-white leading-tight">
                        Orchestrate workforce, finance, and enterprise governance with total clarity.
                    </h2>
                    <div className="space-y-3 text-sm text-white/80">
                        <div className="flex items-center gap-2.5">
                            <CheckCircle2 className="h-4 w-4 text-emerald-400 shrink-0" />
                            <span>Executive dashboard & real-time corporate telemetry</span>
                        </div>
                        <div className="flex items-center gap-2.5">
                            <CheckCircle2 className="h-4 w-4 text-emerald-400 shrink-0" />
                            <span>Multi-tenant entity and subsidiary role management</span>
                        </div>
                        <div className="flex items-center gap-2.5">
                            <CheckCircle2 className="h-4 w-4 text-emerald-400 shrink-0" />
                            <span>SOC2-compliant audit trails and approval workflows</span>
                        </div>
                    </div>
                </div>

                {/* Quote or Footer */}
                <div className="relative z-20 flex items-center justify-between text-xs text-white/60 pt-6 border-t border-white/10">
                    <div className="flex items-center gap-1.5">
                        <ShieldCheck className="h-4 w-4 text-white/80" />
                        <span>Enterprise Cloud Architecture</span>
                    </div>
                    <span>© {new Date().getFullYear()} Drexsta Enterprise</span>
                </div>
            </div>

            {/* Right Pane (Form) */}
            <div className="w-full p-6 sm:p-10 lg:p-12 flex items-center justify-center">
                <div className="mx-auto flex w-full flex-col justify-center space-y-6 sm:w-[380px]">
                    <div className="flex flex-col items-center gap-2 lg:hidden text-center">
                        <Link href={route('home')} className="flex items-center gap-2 font-bold text-lg">
                            <AppLogoIcon className="h-8 w-8 fill-current text-primary" />
                            <span>Drexsta</span>
                        </Link>
                    </div>

                    <div className="flex flex-col gap-1.5 text-center sm:text-left">
                        <h1 className="text-2xl font-bold tracking-tight text-foreground">{title}</h1>
                        {description && (
                            <p className="text-xs sm:text-sm text-muted-foreground">{description}</p>
                        )}
                    </div>

                    <div className="p-6 sm:p-8 rounded-2xl bg-card border border-border/80 shadow-md">
                        {children}
                    </div>
                </div>
            </div>
        </div>
    );
}
