import AppLogoIcon from './app-logo-icon';
import { usePage } from '@inertiajs/react';

export default function AppLogo() {
    const appName = (usePage().props as { appName?: string })?.appName || 'Drexsta';

    return (
        <div className="flex items-center gap-2.5">
            <div className="flex aspect-square size-8.5 items-center justify-center rounded-lg bg-primary text-primary-foreground shadow-xs transition-transform duration-200 group-hover:scale-102">
                <AppLogoIcon className="size-4.5 fill-current text-primary-foreground" />
            </div>
            <div className="grid flex-1 text-left leading-tight">
                <div className="flex items-center gap-1.5">
                    <span className="truncate text-xs font-bold tracking-tight text-foreground">
                        {appName}
                    </span>
                    <span className="inline-flex items-center px-1.5 py-0.2 rounded text-[9px] font-semibold bg-secondary text-secondary-foreground border border-border/70 uppercase tracking-wider">
                        Enterprise
                    </span>
                </div>
                <span className="truncate text-[10px] text-muted-foreground font-medium">
                    Corporate Management
                </span>
            </div>
        </div>
    );
}
