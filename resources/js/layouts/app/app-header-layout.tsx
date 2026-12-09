import { AppContent } from '@/components/layout/app-content';
import { AppShell } from '@/components/layout/app-shell';
import { UnifiedHeader } from '@/components/layout/unified-header';
import { type BreadcrumbItem } from '@/types';
import type { PropsWithChildren } from 'react';

export default function AppHeaderLayout({
    children,
    breadcrumbs = [],
}: PropsWithChildren<{ breadcrumbs?: BreadcrumbItem[] }>) {
    return (
        <AppShell variant="header">
            <UnifiedHeader breadcrumbs={breadcrumbs} />
            <AppContent variant="header">
                <div className="w-full space-y-6">
                    {children}
                </div>
            </AppContent>
        </AppShell>
    );
}
