import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuSeparator, DropdownMenuTrigger } from '@/components/ui/dropdown-menu';
import { Edit, Eye, MoreHorizontal, Trash2 } from 'lucide-react';
import { Button } from '../ui/button';
import usePermissions from '@/hooks/use-permissions';
import { JobTitle } from '@/types/job-titles';
import useTranslation from '@/hooks/use-translation';

interface JobTitleTableActionsProps {
    jobTitle: JobTitle;
    setEditingJobTitle: (jobTitle: JobTitle) => void;
    setDeletingJobTitle: (jobTitle: JobTitle) => void;
    setViewingJobTitle: (jobTitle: JobTitle) => void;
}

export default function JobTitleTableActions({ jobTitle, setEditingJobTitle, setDeletingJobTitle, setViewingJobTitle }: JobTitleTableActionsProps) {
    const { can } = usePermissions();
    const { t } = useTranslation();

    return (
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
                    {t('main.action_options.view')}
                </DropdownMenuItem>
                {can('job-titles.edit') && (
                    <DropdownMenuItem onClick={() => setEditingJobTitle(jobTitle)}>
                        <Edit className="mr-2 h-4 w-4" />
                        {t('main.action_options.edit')}
                    </DropdownMenuItem>
                )}
                <DropdownMenuSeparator />
                {can('job-titles.delete') && (
                    <DropdownMenuItem onClick={() => setDeletingJobTitle(jobTitle)} className="text-destructive">
                        <Trash2 className="mr-2 h-4 w-4" />
                        {t('main.action_options.delete')}
                    </DropdownMenuItem>
                )}
            </DropdownMenuContent>
        </DropdownMenu>
    );
}
