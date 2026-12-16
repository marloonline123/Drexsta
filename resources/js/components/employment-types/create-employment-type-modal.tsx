import BaseModal from '@/components/shared/base-modal';
import EmploymentTypeForm from './employment-type-form';
import useTranslation from '@/hooks/use-translation';

interface CreateEmploymentTypeModalProps {
    open: boolean;
    onOpenChange: (open: boolean) => void;
    onSuccess: () => void;
}

export default function CreateEmploymentTypeModal({ open, onOpenChange, onSuccess }: CreateEmploymentTypeModalProps) {
    const { translate } = useTranslation();
    return (
        <BaseModal
            open={open}
            onOpenChange={onOpenChange}
            title={translate('employment_types.modals.create.title')}
            description={translate('employment_types.modals.create.description')}
            form={
                <EmploymentTypeForm
                    action={route('dashboard.employment-types.store')}
                    method="post"
                    onSuccess={onSuccess}
                />
            }
        />
    );
}