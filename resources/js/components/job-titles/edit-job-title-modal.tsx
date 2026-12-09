import useTranslation from '@/hooks/use-translation';
import { JobTitle } from '@/types/job-titles';
import JobTitleForm from './job-title-form';
import SharedModal from '../shared/shared-modal';

interface EditJobTitleModalProps {
    jobTitle: JobTitle;
    open: boolean;
    onOpenChange: (open: boolean) => void;
    onSuccess: () => void;
}

export default function EditJobTitleModal({ jobTitle, open, onOpenChange, onSuccess }: EditJobTitleModalProps) {
    const { translate } = useTranslation();
    return (
        <SharedModal
            title={translate('job_titles.modals.edit.title')}
            description={translate('jobTitles.modals.edit.description')}
            form={
                <JobTitleForm
                    jobTitle={jobTitle}
                    action={route('dashboard.job-titles.update')}
                    method="post"
                    onSuccess={onSuccess}
                />
            }
            open={open}
            onOpenChange={onOpenChange}
        />
    );
}
