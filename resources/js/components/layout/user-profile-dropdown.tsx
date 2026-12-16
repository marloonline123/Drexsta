import { useInitials } from "@/hooks/use-initials";
import { Avatar, AvatarFallback, AvatarImage } from "../ui/avatar";
import { Button } from "../ui/button";
import { DropdownMenu, DropdownMenuContent, DropdownMenuTrigger } from "../ui/dropdown-menu";
import { UserMenuContent } from "../user-menu-content";
import { SharedData } from "@/types";
import { usePage } from "@inertiajs/react";

interface UserProfileDropdownProps {

}

export default function UserProfileDropdown(props: UserProfileDropdownProps) {
    const auth = usePage<SharedData>().props.auth;
    const user = auth?.user;

    if (!user) return null;

    const getInitials = useInitials();
    const currentCompany = user?.activeCompany;

    const userRole = currentCompany?.myRole || (user?.roles && user.roles.length > 0 ? user.roles[0].name : 'Member');

    return (
        <DropdownMenu>
            <DropdownMenuTrigger asChild>
                <Button
                    variant="ghost"
                    className="relative flex items-center gap-2 h-9 pl-1.5 pr-2.5 rounded-full hover:bg-muted transition-colors border border-transparent hover:border-border/60"
                >
                    <Avatar className="h-7 w-7 rounded-full border border-primary/20">
                        <AvatarImage src={user.avatar} alt={user.name} />
                        <AvatarFallback className="bg-primary/10 text-primary text-xs font-bold">
                            {getInitials(user.name)}
                        </AvatarFallback>
                    </Avatar>
                    <div className="hidden lg:flex flex-col text-left leading-tight">
                        <span className="text-xs font-bold text-foreground max-w-[120px] truncate">
                            {user.name}
                        </span>
                        <span className="text-[10px] text-muted-foreground capitalize truncate">
                            {userRole}
                        </span>
                    </div>
                </Button>
            </DropdownMenuTrigger>
            <DropdownMenuContent className="w-56 rounded-xl shadow-xl border-border/80" align="end">
                <UserMenuContent user={user} />
            </DropdownMenuContent>
        </DropdownMenu>
    );
}
