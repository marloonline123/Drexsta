import BaseModal from '@/components/shared/base-modal';
import JobTitleForm from './job-title-form';
import useTranslation from '@/hooks/use-translation';

interface CreateJobTitleModalProps {
    open: boolean;
    onOpenChange: (open: boolean) => void;
    onSuccess: () => void;
}

export default function CreateJobTitleModal({ open, onOpenChange, onSuccess }: CreateJobTitleModalProps) {
    const { translate } = useTranslation();
    return (
        <BaseModal
            title={translate('job_titles.modals.create.title')}
            description={translate('job_titles.modals.create.description')}
            form={
                <JobTitleForm
                    action={route('dashboard.job-titles.store')}
                    method="post"
                    onSuccess={onSuccess}
                    onOpenChange={onOpenChange}
                />
            }
            open={open}
            onOpenChange={onOpenChange}
        />

    );
}