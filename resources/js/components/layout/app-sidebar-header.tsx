import { UnifiedHeader } from './unified-header';
import { type BreadcrumbItem as BreadcrumbItemType } from '@/types';

export function AppSidebarHeader({ breadcrumbs = [] }: { breadcrumbs?: BreadcrumbItemType[] }) {
    return <UnifiedHeader breadcrumbs={breadcrumbs} />;
}
