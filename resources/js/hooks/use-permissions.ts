import { PageProps } from '@/types';
import { usePage } from '@inertiajs/react';

export const usePermissions = () => {
    const {
        auth: { user },
    } = usePage<PageProps>().props;

    const can = (permission: string): boolean => {
        return user.permissions.find((p) => p.name === permission) ? true : false;
    };

    return { can }
};

export default usePermissions;
