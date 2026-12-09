import { PageProps } from '@/types';
import { usePage } from '@inertiajs/react';

export default function useTranslation() {
    const translations = usePage<PageProps>().props.translations;

    const translate = (key: string, fallback?: string): string => {
        // Handle nested keys like 'admin.jobTitles.title'
        if (!translations) return fallback ?? key;
        
        const keys = key.split('.');
        let result: any = translations;
        
        for (const k of keys) {
            if (result && typeof result === 'object' && k in result) {
                result = result[k];
            } else {
                return fallback ?? key;
            }
        }
        
        return typeof result === 'string' ? result : (fallback ?? key);
    };

    return {
        translate,
        t: translate,
    };
}
