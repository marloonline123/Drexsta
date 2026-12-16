import { Bell, Check, Clock, Sparkles } from "lucide-react";
import { Button } from "../ui/button";
import { DropdownMenu, DropdownMenuContent, DropdownMenuTrigger } from "../ui/dropdown-menu";
import { Badge } from "../ui/badge";
import { useState } from "react";
import { useLanguage } from "@/hooks/use-language";

interface NotificationDropdownProps {

}

export default function NotificationDropdown(props: NotificationDropdownProps) {
    const { t } = useLanguage();
    const [notifications, setNotifications] = useState([
        { id: 1, title: 'Q1 Payroll batch ready for approval', category: 'payroll', time: '10m ago', unread: true },
        { id: 2, title: 'Sarah Johnson submitted annual leave', category: 'leave', time: '35m ago', unread: true },
        { id: 3, title: 'Quarterly compliance check completed', category: 'compliance', time: '2h ago', unread: false },
        { id: 4, title: 'Senior Engineer candidate offer accepted', category: 'recruitment', time: '5h ago', unread: false },
    ]);

    const [activeFilter, setActiveFilter] = useState<'all' | 'unread'>('all');

    const unreadCount = notifications.filter((n) => n.unread).length;

    const filteredNotifications = activeFilter === 'all'
        ? notifications
        : notifications.filter((n) => n.unread);

    const markAllAsRead = () => {
        setNotifications((prev) => prev.map((item) => ({ ...item, unread: false })));
    };

    return (
        <DropdownMenu>
            <DropdownMenuTrigger asChild>
                <Button
                    variant="ghost"
                    size="icon"
                    className="relative h-8.5 w-8.5 rounded-lg hover:bg-muted text-muted-foreground hover:text-foreground transition-colors"
                >
                    <Bell className="h-4 w-4" />
                    {unreadCount > 0 && (
                        <span className="absolute top-1.5 right-1.5 flex h-2 w-2">
                            <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-primary opacity-75"></span>
                            <span className="relative inline-flex rounded-full h-2 w-2 bg-primary"></span>
                        </span>
                    )}
                    <span className="sr-only">Notifications</span>
                </Button>
            </DropdownMenuTrigger>
            <DropdownMenuContent align="end" className="w-84 p-0 shadow-xl border-border/80 rounded-xl">
                <div className="flex items-center justify-between p-3.5 border-b border-border/60 bg-muted/20">
                    <div className="flex items-center gap-2">
                        <span className="font-bold text-sm text-foreground">
                            {t('notifications.title', 'Notifications')}
                        </span>
                        {unreadCount > 0 && (
                            <Badge className="text-[10px] px-1.5 py-0 h-5 font-semibold rounded-full bg-primary text-primary-foreground">
                                {unreadCount} {t('notifications.new', 'new')}
                            </Badge>
                        )}
                    </div>
                    {unreadCount > 0 && (
                        <Button
                            variant="ghost"
                            size="sm"
                            onClick={markAllAsRead}
                            className="h-7 text-xs text-muted-foreground hover:text-primary px-2"
                        >
                            <Check className="h-3.5 w-3.5 mr-1" />
                            {t('notifications.markRead', 'Mark read')}
                        </Button>
                    )}
                </div>

                {/* Filter Bar */}
                <div className="flex gap-1 p-2 border-b border-border/40 text-xs">
                    <button
                        onClick={() => setActiveFilter('all')}
                        className={`px-2.5 py-1 rounded-md font-medium transition-colors ${activeFilter === 'all'
                            ? 'bg-muted text-foreground'
                            : 'text-muted-foreground hover:text-foreground'
                            }`}
                    >
                        All
                    </button>
                    <button
                        onClick={() => setActiveFilter('unread')}
                        className={`px-2.5 py-1 rounded-md font-medium transition-colors ${activeFilter === 'unread'
                            ? 'bg-muted text-foreground'
                            : 'text-muted-foreground hover:text-foreground'
                            }`}
                    >
                        Unread ({unreadCount})
                    </button>
                </div>

                <div className="divide-y divide-border/40 max-h-[320px] overflow-y-auto">
                    {filteredNotifications.length === 0 ? (
                        <div className="py-8 text-center text-xs text-muted-foreground">
                            {t('notifications.empty', 'No notifications to display')}
                        </div>
                    ) : (
                        filteredNotifications.map((n) => (
                            <div
                                key={n.id}
                                className={`flex items-start gap-3 p-3 text-xs transition-colors hover:bg-muted/50 ${n.unread ? 'bg-primary/5' : ''
                                    }`}
                            >
                                <div className="mt-0.5 rounded-full p-1.5 bg-muted text-foreground shrink-0">
                                    <Sparkles className="h-3.5 w-3.5 text-primary" />
                                </div>
                                <div className="flex-1 min-w-0">
                                    <p className={`text-foreground leading-snug ${n.unread ? 'font-semibold' : 'font-normal'}`}>
                                        {n.title}
                                    </p>
                                    <span className="text-[10px] text-muted-foreground flex items-center gap-1 mt-1">
                                        <Clock className="h-2.5 w-2.5" />
                                        {n.time}
                                    </span>
                                </div>
                                {n.unread && (
                                    <span className="h-1.5 w-1.5 rounded-full bg-primary mt-1.5 shrink-0"></span>
                                )}
                            </div>
                        ))
                    )}
                </div>
            </DropdownMenuContent>
        </DropdownMenu>
    );
}
