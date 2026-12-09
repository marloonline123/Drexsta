import { useCallback, useEffect } from 'react';
import { useForm, usePage } from '@inertiajs/react';
import useTranslation from '@/hooks/use-translation';

export function useLanguage() {
    const { props } = usePage();
    const { post } = useForm();
    const { translate } = useTranslation();
    
    const isRTL = props.locale === 'ar';
    const currentLanguage = (props.locale as string) || 'en';

    const changeLanguage = useCallback(async (lng: string) => {
        post(route('locale.set', lng), {
            preserveScroll: true
        });
    }, [post]);

    return {
        t: translate,
        translate,
        isRTL,
        currentLanguage,
        changeLanguage,
    };
}
