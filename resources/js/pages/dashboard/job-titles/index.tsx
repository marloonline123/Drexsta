import { Head } from '@inertiajs/react';
import AppLayout from '@/layouts/app-layout';
import { type BreadcrumbItem } from '@/types';
import { Button } from '@/components/ui/button';
import { JobTitle } from '@/types/job-titles';
import { PaginatedData } from '@/types/global';
import JobTitlesList from '@/components/job-titles/job-titles-list';
import CreateJobTitleModal from '@/components/job-titles/create-job-title-modal';
import { Plus, BadgeCheck } from 'lucide-react';
import Filter from '@/components/shared/filter';
import { useState } from 'react';
import EmptyResource from '@/components/shared/empty-resource';
import PageHeader from '@/components/shared/page-header';
import ResourceList from '@/components/shared/resource-list';
import useTranslation from '@/hooks/use-translation';
import usePermissions from '@/hooks/use-permissions';


interface JobTitlesIndexProps {
    jobTitles: PaginatedData<JobTitle>;
}

export default function JobTitlesIndex({ jobTitles }: JobTitlesIndexProps) {
    const jobTitlesData = jobTitles?.data ?? [];
    const [isCreateModalOpen, setIsCreateModalOpen] = useState(false);
    const { translate } = useTranslation(); 
    const { can } = usePermissions();   

    const breadcrumbs: BreadcrumbItem[] = [
        {
            title: translate('nav.dashboard'),
            href: route('dashboard.index'),
        },
        {
            title: translate('job_titles.title'),
            href: route('dashboard.job-titles.index'),
        },
    ];
    
    return (
        <AppLayout breadcrumbs={breadcrumbs}>
            <Head title="Job Titles - Administration" />

            <div className="flex-1 space-y-6 p-6">
                {/* Header */}
                <PageHeader
                    title={
                        <h1 className="text-3xl font-bold tracking-tight flex items-center gap-2">
                            <BadgeCheck className="h-8 w-8" />
                            {translate('job_titles.title')}
                        </h1>
                    }
                    description={translate('job_titles.description')}
                    action={
                        can('job-titles.create') && (
                            <Button onClick={() => setIsCreateModalOpen(true)}>
                                <Plus className="mr-2 h-4 w-4" />
                                {translate('job_titles.addTitle')}
                            </Button>
                        )
                    }
                
                />

                {/* Filters and Search */}
                <Filter
                    routeName='dashboard.job-titles.index'
                    fields={{
                        search: { type: 'text', placeholder: translate('job_titles.searchPlaceholder') },
                        status: {
                            type: 'select', 
                            placeholder: translate('main.select'), 
                            options: [
                                { value: 'all', label: translate('main.all') },
                                { value: 'active', label: translate('main.active') },
                                { value: 'inactive', label: translate('main.inactive') },
                            ]
                        },
                    }}
                />

                {/* Job Titles List */}
                <ResourceList
                    dataLenght={jobTitlesData.length}
                    filled={
                        <JobTitlesList 
                            jobTitles={jobTitlesData} 
                        />
                    }
                    empty={
                        <EmptyResource 
                            icon={BadgeCheck}
                            title={translate('common.noData')}
                            description={translate('job_titles.emptyDescription')}
                        />
                    }
                    paginationData={jobTitles?.meta}
                />
            </div>

            {/* Create Modal */}
            <CreateJobTitleModal
                open={isCreateModalOpen}
                onOpenChange={setIsCreateModalOpen}
                onSuccess={() => {
                    setIsCreateModalOpen(false);
                }}
            />
        </AppLayout>
    );
}