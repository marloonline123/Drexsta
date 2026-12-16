import useTranslation from '@/hooks/use-translation';
import { JobTitle } from '@/types/job-titles';
import JobTitleForm from './job-title-form';
import BaseModal from '@/components/shared/base-modal';

interface EditJobTitleModalProps {
    jobTitle: JobTitle;
    open: boolean;
    onOpenChange: (open: boolean) => void;
    onSuccess: () => void;
}

export default function EditJobTitleModal({ jobTitle, open, onOpenChange, onSuccess }: EditJobTitleModalProps) {
    const { translate } = useTranslation();
    return (
        <BaseModal
            title={translate('job_titles.modals.edit.title')}
            description={translate('job_titles.modals.edit.description')}
            form={
                <JobTitleForm
                    jobTitle={jobTitle}
                    action={route('dashboard.job-titles.update', jobTitle)}
                    method="patch"
                    onSuccess={onSuccess}
                    onOpenChange={onOpenChange}
                />
            }
            open={open}
            onOpenChange={onOpenChange}
        />
    );
}
