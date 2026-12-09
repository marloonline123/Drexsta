import { SidebarInset } from '@/components/ui/sidebar';
import { cn } from '@/lib/utils';
import * as React from 'react';

interface AppContentProps extends React.ComponentProps<'main'> {
    variant?: 'header' | 'sidebar';
}

export function AppContent({ variant = 'header', children, className, ...props }: AppContentProps) {
    if (variant === 'sidebar') {
        return (
            <SidebarInset
                className={cn(
                    'w-full flex-1 min-w-0 relative overflow-x-hidden flex flex-col bg-background selection:bg-primary/15 selection:text-primary transition-colors',
                    className
                )}
                {...props}
            >
                {children}
            </SidebarInset>
        );
    }

    return (
        <main
            className={cn(
                'mx-auto flex h-full w-full max-w-[1600px] flex-1 flex-col gap-4 p-4 sm:p-6 lg:p-8',
                className
            )}
            {...props}
        >
            {children}
        </main>
    );
}
