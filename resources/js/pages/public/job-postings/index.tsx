import { Head, Link, router } from '@inertiajs/react';
import { Building, MapPin, Search, X } from 'lucide-react';
import { Button, buttonVariants } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import { JobPosting } from '@/types/job-postings';
import { useLanguage } from '@/hooks/use-language';
import { PaginatedData } from '@/types/global';
import { Company } from '@/types/companies';
import PublicLayout from '@/layouts/public-layout';
import { Input } from '@/components/ui/input';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { Department } from '@/types/deparments';
import { EmploymentType } from '@/types/employment-types';
import { useCallback, useEffect, useState } from 'react';
import { useDebounce } from '@/hooks/use-debounce';
import { truncateText } from '@/lib/utils';


interface JobPostingsIndexProps {
    postings: PaginatedData<JobPosting>;
    company: Company;
    departments: Department[];
    employmentTypes: EmploymentType[];
    filters: {
        search: string;
        department: string;
        employment_type: string;
    };
}

export default function PublicJobPostingsIndex({ postings: initialPostings, company, departments, employmentTypes, filters }: JobPostingsIndexProps) {
    const { t } = useLanguage();
    const [postings, setPostings] = useState(initialPostings.data);
    const [nextPageUrl, setNextPageUrl] = useState(initialPostings.links.next);
    const [search, setSearch] = useState(filters.search || '');
    const [department, setDepartment] = useState(filters.department || '');
    const [employmentType, setEmploymentType] = useState(filters.employment_type || '');

    const debouncedSearch = useDebounce(search, 300);

    const loadMorePostings = useCallback(() => {
        if (!nextPageUrl) return;

        router.get(nextPageUrl, {}, {
            preserveState: true,
            preserveScroll: true,
        });
    }, [nextPageUrl]);

    useEffect(() => {
        const params: Partial<typeof filters> = { search: debouncedSearch, department, employment_type: employmentType };
        if (!debouncedSearch) delete params.search;
        if (!department) delete params.department;
        if (!employmentType) delete params.employment_type;

        router.get(route('jobs.index', { company: company.slug }), params, {
            preserveState: true,
            replace: true,
        });
    }, [debouncedSearch, department, employmentType, company.slug]);

    const clearFilters = () => {
        setSearch('');
        setDepartment('');
        setEmploymentType('');
    };

    return (
        <PublicLayout>
            <Head title={t('publicJobs.title')} />
            <div className="space-y-8">
                <Card>
                    <CardContent className="p-6">
                        <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
                            <div className="md:col-span-2 relative">
                                <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-5 w-5 text-muted-foreground" />
                                <Input
                                    placeholder={t('publicJobs.searchPlaceholder')}
                                    className="pl-10"
                                    value={search}
                                    onChange={(e) => setSearch(e.target.value)}
                                />
                            </div>
                            <Select value={department} onValueChange={setDepartment}>
                                <SelectTrigger>
                                    <SelectValue placeholder={t('publicJobs.filterDepartment')} />
                                </SelectTrigger>
                                <SelectContent>
                                    <SelectItem value="all">{t('publicJobs.allDepartments')}</SelectItem>
                                    {departments.map(dep => (
                                        <SelectItem key={dep.id} value={dep.id.toString()}>{dep.name}</SelectItem>
                                    ))}
                                </SelectContent>
                            </Select>
                            <Select value={employmentType} onValueChange={setEmploymentType}>
                                <SelectTrigger>
                                    <SelectValue placeholder={t('publicJobs.filterEmploymentType')} />
                                </SelectTrigger>
                                <SelectContent>
                                    <SelectItem value="all">{t('publicJobs.allTypes')}</SelectItem>
                                    {employmentTypes.map(type => (
                                        <SelectItem key={type.id} value={type.id.toString()}>{type.name}</SelectItem>
                                    ))}
                                </SelectContent>
                            </Select>
                        </div>
                        {(search || department || employmentType) && (
                            <Button variant="ghost" onClick={clearFilters} className="mt-4">
                                <X className="h-4 w-4 mr-2" />
                                {t('publicJobs.clearFilters')}
                            </Button>
                        )}
                    </CardContent>
                </Card>

                {postings.length > 0 ? (
                    <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-6">
                        {postings.map((posting) => (
                            <Card key={posting.slug} className="h-full hover:shadow-lg transition-all duration-300 border-0 shadow-sm hover:shadow-primary/10">
                                <CardHeader className="pb-3">
                                    <div className="flex items-start justify-between gap-3">
                                        <CardTitle className="text-lg leading-tight line-clamp-2 flex-1">{truncateText(posting.title, 50)}</CardTitle>
                                    </div>
                                    <CardDescription className="flex items-center text-sm">
                                        <Building className="h-4 w-4 mr-2 text-muted-foreground" />
                                        <span className="font-medium">{posting.company.name}</span>
                                    </CardDescription>
                                </CardHeader>
                                <CardContent className="pt-0">
                                    <div className="space-y-2">
                                        <div className="flex items-center text-sm text-muted-foreground">
                                            <MapPin className="h-4 w-4 mr-2" />
                                            <span>{posting.location || t('publicJobs.remote')}</span>
                                        </div>
                                        <div className="flex items-center text-sm text-muted-foreground">
                                            {/* <MapPin className="h-4 w-4 mr-2" /> */}
                                            <Badge className="shrink-0">
                                                {posting.is_remote ? t('publicJobs.remote') : posting.employmentType.name}
                                            </Badge>
                                        </div>
                                        {posting.min_salary && posting.max_salary && (
                                            <div className="flex items-center text-sm text-muted-foreground">
                                                <span className="font-medium text-foreground">
                                                    ${posting.min_salary.toLocaleString()} - ${posting.max_salary.toLocaleString()}
                                                </span>
                                            </div>
                                        )}
                                        {posting.description && (
                                            <p className="text-sm text-muted-foreground line-clamp-2 mt-3">
                                                {truncateText(posting.description, 100)}
                                            </p>
                                        )}

                                        <Link href={route('jobs.show', { company: company.slug, jobPosting: posting.slug })}
                                            className={buttonVariants({ variant: 'default', className: 'mt-4 p-0 w-full' })}
                                        >
                                            {t('publicJobs.viewDetails')}
                                        </Link>
                                    </div>
                                </CardContent>
                            </Card>
                        ))}
                    </div>
                ) : (
                    <div className="text-center py-16">
                        <Search className="h-16 w-16 mx-auto text-muted-foreground" />
                        <h3 className="mt-4 text-xl font-semibold">{t('publicJobs.noResults')}</h3>
                        <p className="mt-2 text-muted-foreground">{t('publicJobs.tryDifferentFilters')}</p>
                    </div>
                )}
                {nextPageUrl && (
                    <div className="text-center mt-8">
                        <Button onClick={loadMorePostings}>{t('publicJobs.loadMore')}</Button>
                    </div>
                )}
            </div>
        </PublicLayout>
    );
}
