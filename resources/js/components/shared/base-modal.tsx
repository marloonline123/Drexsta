import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from '@/components/ui/dialog';
import { ReactNode } from 'react';

interface BaseModalProps {
    open: boolean;
    onOpenChange: (open: boolean) => void;
    title: string | ReactNode;
    description: string | ReactNode;
    form: string | ReactNode;
}

export default function BaseModal({ open, onOpenChange, title, description, form }: BaseModalProps) {
    return (
        <Dialog open={open} onOpenChange={onOpenChange}>
            <DialogContent className="sm:max-w-[500px]">
                <DialogHeader>
                    <DialogTitle>{title}</DialogTitle>
                    <DialogDescription>
                        {description}
                    </DialogDescription>
                </DialogHeader>

                {form}
            </DialogContent>
        </Dialog>
    );
}
