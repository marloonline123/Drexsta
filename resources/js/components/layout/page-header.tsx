import * as React from 'react';
import { Badge } from '@/components/ui/badge';
import { cn } from '@/lib/utils';

interface PageHeaderProps {
    title: string;
    description?: string;
    icon?: React.ComponentType<{ className?: string }>;
    badge?: string;
    badgeVariant?: 'default' | 'secondary' | 'outline' | 'destructive';
    children?: React.ReactNode;
    className?: string;
}

export function PageHeader({
    title,
    description,
    icon: Icon,
    badge,
    badgeVariant = 'secondary',
    children,
    className,
}: PageHeaderProps) {
    return (
        <div
            className={cn(
                'flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between pb-6 border-b border-border/70',
                className
            )}
        >
            <div className="space-y-1">
                <div className="flex items-center gap-2.5">
                    {Icon && (
                        <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-primary/10 text-primary shrink-0 shadow-xs">
                            <Icon className="h-5 w-5" />
                        </div>
                    )}
                    <h1 className="text-2xl sm:text-3xl font-bold tracking-tight text-foreground">
                        {title}
                    </h1>
                    {badge && (
                        <Badge variant={badgeVariant} className="text-xs font-semibold px-2.5 py-0.5 rounded-full">
                            {badge}
                        </Badge>
                    )}
                </div>
                {description && (
                    <p className="text-sm text-muted-foreground leading-relaxed max-w-2xl">
                        {description}
                    </p>
                )}
            </div>

            {children && (
                <div className="flex flex-wrap items-center gap-2.5 sm:self-center">
                    {children}
                </div>
            )}
        </div>
    );
}
