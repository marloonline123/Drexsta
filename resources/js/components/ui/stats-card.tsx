import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { LucideIcon, TrendingUp, TrendingDown, Minus } from 'lucide-react';
import { cn } from '@/lib/utils';

interface StatsCardProps {
    title: string;
    value: string | number;
    change?: string;
    changeType?: 'positive' | 'negative' | 'neutral';
    icon: LucideIcon;
    description?: string;
    loading?: boolean;
    className?: string;
}

export function StatsCard({
    title,
    value,
    change,
    changeType = 'neutral',
    icon: Icon,
    description,
    loading = false,
    className,
}: StatsCardProps) {
    const getTrendBadge = () => {
        if (!change) return null;

        if (changeType === 'positive') {
            return (
                <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded text-[11px] font-semibold bg-emerald-500/10 text-emerald-700 dark:text-emerald-400 border border-emerald-500/20">
                    <TrendingUp className="h-3 w-3" />
                    {change}
                </span>
            );
        }

        if (changeType === 'negative') {
            return (
                <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded text-[11px] font-semibold bg-rose-500/10 text-rose-700 dark:text-rose-400 border border-rose-500/20">
                    <TrendingDown className="h-3 w-3" />
                    {change}
                </span>
            );
        }

        return (
            <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded text-[11px] font-medium bg-muted text-muted-foreground border border-border/60">
                <Minus className="h-3 w-3" />
                {change}
            </span>
        );
    };

    return (
        <Card
            className={cn(
                'group relative overflow-hidden transition-all duration-200 hover:shadow-sm hover:border-foreground/20 bg-card border-border/80 rounded-xl',
                className
            )}
        >
            <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2.5">
                <CardTitle className="text-[11px] font-bold text-muted-foreground uppercase tracking-[0.06em]">
                    {title}
                </CardTitle>
                <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-muted text-muted-foreground border border-border/60 transition-colors group-hover:bg-foreground group-hover:text-background">
                    <Icon className="h-4 w-4" />
                </div>
            </CardHeader>
            <CardContent className="space-y-2">
                <div className="text-2xl sm:text-3xl font-extrabold tracking-tight text-foreground font-mono tabular-nums">
                    {loading ? (
                        <div className="h-8 w-24 bg-muted animate-pulse rounded-md" />
                    ) : (
                        value
                    )}
                </div>

                {(change || description) && (
                    <div className="flex items-center gap-2 pt-0.5">
                        {getTrendBadge()}
                        {description && (
                            <span className="text-xs text-muted-foreground truncate">
                                {description}
                            </span>
                        )}
                    </div>
                )}
            </CardContent>
        </Card>
    );
}
