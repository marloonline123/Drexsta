import { Button } from '@/components/ui/button';
import { Card, CardContent } from '@/components/ui/card';
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuSeparator, DropdownMenuTrigger } from '@/components/ui/dropdown-menu';
import useTranslation from '@/hooks/use-translation';
import { JobTitle } from '@/types/job-titles';
import { BadgeCheck, Edit, Eye, MoreHorizontal, Trash2 } from 'lucide-react';
import { useState } from 'react';
import { DataTable } from '../shared/data-table';
import IsActiveTogglar from '../shared/is-active-togglar';
import { StatusBadge } from '../shared/status-badge';
import DeleteJobTitleModal from './delete-job-title-modal';
import EditJobTitleModal from './edit-job-title-modal';
import ViewJobTitleModal from './view-job-title-modal';
import usePermissions from '@/hooks/use-permissions';

interface JobTitlesListProps {
    jobTitles: JobTitle[];
}

export default function JobTitlesList({ jobTitles }: JobTitlesListProps) {
    const [editingJobTitle, setEditingJobTitle] = useState<JobTitle | null>(null);
    const [deletingJobTitle, setDeletingJobTitle] = useState<JobTitle | null>(null);
    const [viewingJobTitle, setViewingJobTitle] = useState<JobTitle | null>(null);
    const { translate } = useTranslation();
    const { can } = usePermissions();   


    const columns = [
        {
            header: translate('main.headers.title'),
            accessorKey: 'title' as keyof JobTitle,
            cell: (jobTitle: JobTitle) => (
                <div className="flex items-center gap-2">
                    <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-primary/10">
                        <BadgeCheck className="h-4 w-4 text-primary" />
                    </div>
                    <div>
                        <div className="font-medium">{jobTitle.title}</div>
                        {/* <div className="text-sm text-muted-foreground">{jobTitle.slug}</div> */}
                    </div>
                </div>
            ),
        },
        {
            header: translate('main.headers.status'),
            cell: (jobTitle: JobTitle) => (
                <IsActiveTogglar route={route('dashboard.job-titles.toggle-status', jobTitle)} children={<StatusBadge status={!!jobTitle.is_active} />} />
            ),
        },
        { header: translate('main.headers.date'), accessorKey: 'created_at' as keyof JobTitle },
        {
            header: translate('main.headers.actions'),
            className: 'text-center',
            cell: (jobTitle: JobTitle) => (
                <DropdownMenu>
                    <DropdownMenuTrigger asChild>
                        <Button variant="ghost" className="h-8 w-8 p-0">
                            <span className="sr-only">Open menu</span>
                            <MoreHorizontal className="h-4 w-4" />
                        </Button>
                    </DropdownMenuTrigger>
                    <DropdownMenuContent align="end">
                        <DropdownMenuItem onClick={() => setViewingJobTitle(jobTitle)}>
                            <Eye className="mr-2 h-4 w-4" />
                            {translate('main.action_options.view')}
                        </DropdownMenuItem>
                        {can('job-titles.edit') && (
                            <DropdownMenuItem onClick={() => setEditingJobTitle(jobTitle)}>
                                <Edit className="mr-2 h-4 w-4" />
                                {translate('main.action_options.edit')}
                            </DropdownMenuItem>
                        )}
                        <DropdownMenuSeparator />
                        {can('job-titles.delete') && (
                            <DropdownMenuItem onClick={() => setDeletingJobTitle(jobTitle)} className="text-destructive">
                                <Trash2 className="mr-2 h-4 w-4" />
                                {translate('main.action_options.delete')}
                            </DropdownMenuItem>
                        )}
                    </DropdownMenuContent>
                </DropdownMenu>
            ),
        },
    ];

    return (
        <div className="bg-card">
            {jobTitles.length > 0 ? (
                <div className="rounded-md border">
                    <DataTable data={jobTitles} columns={columns} />
                </div>
            ) : (
                <Card>
                    <CardContent className="p-12 text-center">
                        <BadgeCheck className="mx-auto mb-4 h-12 w-12 text-muted-foreground" />
                        <h3 className="mb-2 text-lg font-medium">{translate('jobTitles.empty.title')}</h3>
                        <p className="text-muted-foreground">{translate('jobTitles.empty.description')}</p>
                    </CardContent>
                </Card>
            )}

            {/* Modals */}
            {editingJobTitle && (
                <EditJobTitleModal
                    jobTitle={editingJobTitle}
                    open={true}
                    onOpenChange={(open) => !open && setEditingJobTitle(null)}
                    onSuccess={() => {
                        setEditingJobTitle(null);
                    }}
                />
            )}

            {deletingJobTitle && (
                <DeleteJobTitleModal
                    jobTitle={deletingJobTitle}
                    open={true}
                    onOpenChange={(open) => !open && setDeletingJobTitle(null)}
                    onSuccess={() => {
                        setDeletingJobTitle(null);
                    }}
                />
            )}

            {viewingJobTitle && (
                <ViewJobTitleModal jobTitle={viewingJobTitle} open={true} onOpenChange={(open) => !open && setViewingJobTitle(null)} />
            )}
        </div>
    );
}
