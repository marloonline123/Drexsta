import { Search } from "lucide-react";
import { Button } from "../ui/button";
import { useLanguage } from "@/hooks/use-language";

interface OmniSearchBarProps {
    setCommandOpen: (open: boolean) => void;
}

export default function OmniSearchBar({ setCommandOpen }: OmniSearchBarProps) {
    const { t } = useLanguage();
    return (
        <Button
            variant="outline"
            onClick={() => setCommandOpen(true)}
            className="w-full justify-between h-9 px-3 rounded-lg border-border/80 bg-muted/30 hover:bg-muted/70 text-muted-foreground hover:text-foreground text-xs sm:text-sm font-normal shadow-2xs transition-all group"
        >
            <div className="flex items-center gap-2 truncate">
                <Search className="h-3.5 w-3.5 sm:h-4 sm:w-4 shrink-0 text-muted-foreground group-hover:text-foreground transition-colors" />
                <span className="truncate">
                    {t('command.searchPlaceholder', 'Search employees, teams, policies...')}
                </span>
            </div>
            <kbd className="pointer-events-none hidden md:inline-flex h-5 select-none items-center gap-0.5 rounded border border-border/80 bg-background px-1.5 font-mono text-[10px] font-medium text-muted-foreground shadow-2xs">
                <span className="text-xs">⌘</span>K
            </kbd>
        </Button>
    );
}
