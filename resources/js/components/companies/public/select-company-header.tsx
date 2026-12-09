import { Button, buttonVariants } from '@/components/ui/button';
import { Avatar, AvatarFallback, AvatarImage } from '@/components/ui/avatar';
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuLabel, DropdownMenuSeparator, DropdownMenuTrigger } from '@/components/ui/dropdown-menu';
import { LanguageToggle } from '@/components/language-toggle';
import AppearanceToggleDropdown from '@/components/appearance-dropdown';
import { type SharedData } from '@/types';
import { Link, usePage } from '@inertiajs/react';
import {
    User,
    LogOut,
    Settings
} from 'lucide-react';

export function SelectCompanyHeader() {
    const { auth } = usePage<SharedData>().props;

    return (
        <header className="fixed top-0 left-0 right-0 z-50 border-b bg-background/95 backdrop-blur supports-[backdrop-filter]:bg-background/60">
            <div className="flex h-14 items-center justify-between px-4">
                {/* Logo/Brand */}
                <div className="flex items-center gap-2">
                    <div className="flex items-center justify-center w-8 h-8 bg-primary rounded-lg">
                        <span className="text-primary-foreground font-bold text-sm">HR</span>
                    </div>
                    <span className="font-semibold text-lg">Drexsta HRM</span>
                </div>

                {/* Right side actions */}
                <div className="flex items-center gap-2">
                    {/* Language Toggle */}
                    <LanguageToggle />

                    {/* Theme Toggle */}
                    <AppearanceToggleDropdown />

                    {/* Logout Button */}
                    <Link href={route('logout')} method="post" className={buttonVariants({ "variant": "destructive" })}>
                        <LogOut className="mr-2 h-4 w-4" />
                        <span>Log out</span>
                    </Link>
                </div>
            </div>
        </header>
    );
}