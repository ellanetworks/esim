import {
  AdminPanelSettings as AdminPanelSettingsIcon,
  Key as KeyIcon,
  ReceiptLong as ReceiptLongIcon,
} from "@mui/icons-material";
import type { AppPage, NavItem } from "@/apps/types";
import AuditLogs from "@/pages/AuditLogs";
import SingleSignOn from "@/pages/SingleSignOn";
import UserDetail from "@/pages/UserDetail";
import Users from "@/pages/Users";

export const platformPages: AppPage[] = [
  { path: "/users", element: <Users />, permission: "user:admin" },
  {
    path: "/single-sign-on",
    element: <SingleSignOn />,
    permission: "oidc:read",
  },
  {
    path: "/users/:email",
    element: <UserDetail />,
    permission: "user:admin",
  },
  {
    path: "/audit-logs",
    element: <AuditLogs />,
    permission: "audit_logs:list",
  },
];

export const platformNav: NavItem[] = [
  {
    to: "/users",
    label: "Users",
    icon: <AdminPanelSettingsIcon color="primary" />,
    permission: "user:admin",
  },
  {
    to: "/single-sign-on",
    label: "Single Sign-On",
    icon: <KeyIcon color="primary" />,
    permission: "oidc:read",
  },
  {
    to: "/audit-logs",
    label: "Audit Logs",
    icon: <ReceiptLongIcon color="primary" />,
    permission: "audit_logs:list",
  },
];
