import * as React from 'react';
import { router } from '@inertiajs/react';
import { useDebounce } from 'use-debounce';
import { Search, X } from 'lucide-react';
import { Input } from '@/components/ui/input';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { useLanguage } from '@/hooks/use-language';
import { cn } from '@/lib/utils';
import { MultiSelect } from '@/components/ui/multi-select';
import MultiSelectSearch from './multi-select-search';

export type FilterFieldType = 'text' | 'select' | 'date' | 'number';

export interface FilterField {
    type: FilterFieldType;
    placeholder?: string;
    label?: string;
    options?: { value: string; label: string }[];
    className?: string;
}

export type MultiSelectField =
    | {
        type: 'static';
        options: { value: string; label: string }[];
        placeholder?: string;
        searchRoute?: never;
    }
    | {
        type: 'dynamic';
        searchRoute: string;
        placeholder?: string;
        options?: never;
    };

export interface FilterProps {
    routeName?: string;
    fullRoute?: string;
    fields: Record<string, FilterField>;
    multiSelectFields?: Record<string, MultiSelectField>;
    className?: string;
    debounceMs?: number;
    only?: string[];
    onFilterChange?: (filters: Record<string, string>) => void;
}

function readFiltersFromUrl(keys: string[]): Record<string, string> {
    if (typeof window === 'undefined') {
        return keys.reduce((acc, k) => ({ ...acc, [k]: '' }), {});
    }
    const query = new URLSearchParams(window.location.search);
    return keys.reduce<Record<string, string>>((acc, key) => {
        acc[key] = query.get(key) ?? '';
        return acc;
    }, {});
}

function serializeFilledFilters(values: Record<string, string>): string {
    const params = new URLSearchParams();
    Object.entries(values)
        .sort(([a], [b]) => a.localeCompare(b))
        .forEach(([key, val]) => {
            if (val !== '' && val !== undefined && val !== null) {
                params.set(key, val);
            }
        });
    return params.toString();
}

export default function Filter({
    routeName = '',
    fullRoute = '',
    fields,
    multiSelectFields = {},
    className,
    debounceMs = 350,
    only,
    onFilterChange,
}: FilterProps) {
    const { t } = useLanguage();

    const allKeys = React.useMemo(
        () => [...Object.keys(fields || {}), ...Object.keys(multiSelectFields || {})],
        [fields, multiSelectFields]
    );

    const emptyFilters = React.useMemo(
        () => allKeys.reduce<Record<string, string>>((acc, k) => ({ ...acc, [k]: '' }), {}),
        [allKeys]
    );

    const [filters, setFilters] = React.useState<Record<string, string>>(() => readFiltersFromUrl(allKeys));
    const [debouncedFilters] = useDebounce(filters, debounceMs);

    const hasMountedRef = React.useRef(false);
    const lastSubmittedQueryRef = React.useRef<string>(
        serializeFilledFilters(readFiltersFromUrl(allKeys))
    );

    const targetUrl = routeName ? route(routeName) : fullRoute;

    const submitFilters = React.useCallback(
        (nextValues: Record<string, string>) => {
            const filledFilters = Object.entries(nextValues).reduce<Record<string, string>>(
                (acc, [key, value]) => {
                    if (value !== '' && value !== undefined && value !== null) {
                        acc[key] = value;
                    }
                    return acc;
                },
                {}
            );

            const serialized = serializeFilledFilters(filledFilters);
            if (serialized === lastSubmittedQueryRef.current) {
                return;
            }
            lastSubmittedQueryRef.current = serialized;

            if (onFilterChange) {
                onFilterChange(filledFilters);
                return;
            }

            if (!targetUrl) return;

            router.get(targetUrl, filledFilters, {
                preserveState: true,
                preserveScroll: true,
                replace: true,
                ...(only && only.length > 0 ? { only } : {}),
            });
        },
        [onFilterChange, only, targetUrl]
    );

    // Sync debounced text/number/date changes to URL (including clearing back to empty)
    React.useEffect(() => {
        if (!hasMountedRef.current) {
            hasMountedRef.current = true;
            return;
        }
        submitFilters(debouncedFilters);
    }, [debouncedFilters, submitFilters]);

    const updateField = (name: string, value: string, immediate = false) => {
        const next = { ...filters, [name]: value };
        setFilters(next);
        if (immediate) {
            submitFilters(next);
        }
    };

    const handleReset = () => {
        setFilters(emptyFilters);
        submitFilters(emptyFilters);
    };

    const activeCount = Object.values(filters).filter((v) => v !== '' && v !== 'all').length;
    const hasAnyValue = Object.values(filters).some((v) => v !== '');

    return (
        <div
            className={cn(
                'flex flex-col sm:flex-row sm:flex-wrap sm:items-center gap-2.5 w-full',
                className
            )}
        >
            {Object.entries(fields).map(([name, field]) => {
                if (field.type === 'text') {
                    const value = filters[name] ?? '';
                    return (
                        <div key={name} className={cn('relative flex flex-1 items-center min-w-[200px]', field.className)}>
                            <Search className="pointer-events-none absolute start-3 top-1/2 -translate-y-1/2 h-4 w-4 text-muted-foreground" />
                            <Input
                                value={value}
                                onChange={(e) => updateField(name, e.target.value)}
                                placeholder={field.placeholder ?? t('common.search', 'Search...')}
                                aria-label={field.label ?? field.placeholder ?? name}
                                className="mt-0 h-9 ps-9 pe-8 bg-background border-border/80 text-sm transition-colors focus-visible:ring-1"
                            />
                            {value && (
                                <button
                                    type="button"
                                    onClick={() => updateField(name, '', true)}
                                    aria-label={t('common.clear', 'Clear')}
                                    className="absolute end-2.5 top-1/2 -translate-y-1/2 rounded-sm p-0.5 text-muted-foreground hover:text-foreground transition-colors"
                                >
                                    <X className="h-3.5 w-3.5" />
                                </button>
                            )}
                        </div>
                    );
                }

                if (field.type === 'date' || field.type === 'number') {
                    return (
                        <div key={name} className={cn('flex items-center w-full sm:w-auto sm:min-w-[160px]', field.className)}>
                            <Input
                                type={field.type}
                                value={filters[name] ?? ''}
                                onChange={(e) => updateField(name, e.target.value)}
                                placeholder={field.placeholder}
                                aria-label={field.label ?? field.placeholder ?? name}
                                className="mt-0 h-9 bg-background border-border/80 text-sm"
                            />
                        </div>
                    );
                }

                if (field.type === 'select') {
                    return (
                        <Select
                            key={name}
                            value={filters[name] || ''}
                            onValueChange={(value) => updateField(name, value, true)}
                        >
                            <SelectTrigger
                                className={cn(
                                    'mt-0 h-9 w-full sm:w-[175px] bg-background border-border/80 text-sm',
                                    field.className
                                )}
                            >
                                <SelectValue placeholder={field.placeholder ?? t('common.select', 'Filter...')} />
                            </SelectTrigger>
                            <SelectContent>
                                {field.options?.map((opt) => (
                                    <SelectItem key={opt.value} value={opt.value}>
                                        {opt.label}
                                    </SelectItem>
                                ))}
                            </SelectContent>
                        </Select>
                    );
                }

                return null;
            })}

            {Object.entries(multiSelectFields).map(([name, field]) => {
                const defaultVals = filters[name] ? filters[name].split(',').filter(Boolean) : [];
                return (
                    <div key={name} className="w-full sm:w-[210px]">
                        {field.type === 'static' ? (
                            <MultiSelect
                                className="w-full"
                                options={field.options}
                                defaultValue={defaultVals}
                                onValueChange={(vals) => updateField(name, vals.join(','), true)}
                                placeholder={field.placeholder}
                            />
                        ) : (
                            <MultiSelectSearch
                                formKey={name}
                                searchRoute={field.searchRoute}
                                defaultValue={defaultVals}
                                setData={(key, val) =>
                                    updateField(
                                        key,
                                        Array.isArray(val) ? val.join(',') : String(val ?? ''),
                                        true
                                    )
                                }
                                placeholder={field.placeholder}
                            />
                        )}
                    </div>
                );
            })}

            {hasAnyValue && (
                <Button
                    type="button"
                    variant="ghost"
                    size="sm"
                    onClick={handleReset}
                    className="h-9 px-2.5 gap-1.5 text-xs text-muted-foreground hover:text-foreground active:scale-[0.97] transition-transform shrink-0 self-start sm:self-auto"
                >
                    <X className="h-3.5 w-3.5" />
                    <span>{t('main.reset', 'Reset')}</span>
                    {/* {activeCount > 0 && (
                        <Badge variant="secondary" className="h-4 px-1.5 text-[10px] font-semibold">
                            {activeCount}
                        </Badge>
                    )} */}
                </Button>
            )}
        </div>
    );
}
