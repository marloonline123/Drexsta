import { Calendar, CheckCheck, FileSpreadsheet, Plus, Users } from "lucide-react";
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuLabel, DropdownMenuTrigger } from "../ui/dropdown-menu";
import { Button } from "../ui/button";
import usePermissions from "@/hooks/use-permissions";
import { useLanguage } from "@/hooks/use-language";
import { router } from "@inertiajs/react";

interface QuickActionsProps {

}

export default function QuickActions(props: QuickActionsProps) {
    const { can } = usePermissions();
    const { t } = useLanguage();

    return (
        <DropdownMenu>
            <DropdownMenuTrigger asChild>
                <Button
                    size="sm"
                    className="hidden md:inline-flex items-center gap-1.5 h-8.5 px-3 rounded-lg font-semibold text-xs shadow-xs"
                >
                    <Plus className="h-3.5 w-3.5" />
                    <span>{t('common.quickAction', 'Quick Action')}</span>
                </Button>
            </DropdownMenuTrigger>
            <DropdownMenuContent align="end" className="w-56 p-1.5 rounded-xl shadow-xl border-border/80">
                <DropdownMenuLabel className="text-[10px] uppercase font-bold tracking-wider text-muted-foreground px-2 py-1">
                    Enterprise Actions
                </DropdownMenuLabel>

                {can('employees.create') && (
                    <DropdownMenuItem
                        className="cursor-pointer text-xs flex items-center gap-2 p-2 rounded-lg"
                        onClick={() => router.visit(route('dashboard.employees.create'))}
                    >
                        <Users className="h-3.5 w-3.5 text-primary" />
                        <span>Add New Employee</span>
                    </DropdownMenuItem>
                )}

                {can('job-requisitions.create') && (
                    <DropdownMenuItem
                        className="cursor-pointer text-xs flex items-center gap-2 p-2 rounded-lg"
                        onClick={() => router.visit(route('dashboard.job-requisitions.create'))}
                    >
                        <FileSpreadsheet className="h-3.5 w-3.5 text-emerald-600" />
                        <span>New Job Requisition</span>
                    </DropdownMenuItem>
                )}

                <DropdownMenuItem
                    className="cursor-pointer text-xs flex items-center gap-2 p-2 rounded-lg"
                    onClick={() => router.visit(route('dashboard.my-leaves.index'))}
                >
                    <Calendar className="h-3.5 w-3.5 text-amber-600" />
                    <span>Request Time Off</span>
                </DropdownMenuItem>

                {can('approval-policies.view') && (
                    <DropdownMenuItem
                        className="cursor-pointer text-xs flex items-center gap-2 p-2 rounded-lg"
                        onClick={() => router.visit(route('dashboard.approval-policies.index'))}
                    >
                        <CheckCheck className="h-3.5 w-3.5 text-blue-600" />
                        <span>Approval Policies</span>
                    </DropdownMenuItem>
                )}
            </DropdownMenuContent>
        </DropdownMenu>
    );
}
