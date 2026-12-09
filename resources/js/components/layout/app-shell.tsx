import { SidebarProvider } from '@/components/ui/sidebar';
import { useLanguage } from '@/hooks/use-language';
import { SharedData } from '@/types';
import { usePage } from '@inertiajs/react';
import { useEffect } from 'react';
import { cn } from '@/lib/utils';

interface AppShellProps {
    children: React.ReactNode;
    variant?: 'header' | 'sidebar';
}

export function AppShell({ children, variant = 'header' }: AppShellProps) {
    const isOpen = usePage<SharedData>().props.sidebarOpen;
    const { isRTL } = useLanguage();

    useEffect(() => {
        // Synchronize RTL class and html attributes
        document.body.classList.toggle('rtl', isRTL);
        document.body.classList.toggle('ltr', !isRTL);
        document.documentElement.dir = isRTL ? 'rtl' : 'ltr';
        document.documentElement.lang = isRTL ? 'ar' : 'en';
    }, [isRTL]);

    if (variant === 'header') {
        return (
            <div
                className={cn(
                    'min-h-screen w-full flex flex-col bg-background text-foreground antialiased selection:bg-primary/15 selection:text-primary',
                    isRTL && 'rtl'
                )}
                dir={isRTL ? 'rtl' : 'ltr'}
            >
                {children}
            </div>
        );
    }

    return (
        <div
            className={cn(
                'min-h-screen w-full bg-background flex text-foreground antialiased selection:bg-primary/15 selection:text-primary',
                isRTL ? 'rtl' : 'ltr'
            )}
            dir={isRTL ? 'rtl' : 'ltr'}
        >
            <SidebarProvider defaultOpen={isOpen !== false}>{children}</SidebarProvider>
        </div>
    );
}
