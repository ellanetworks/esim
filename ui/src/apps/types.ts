import type { ReactElement, ReactNode } from "react";
import type { Permission } from "@/contexts/AuthContext";

export interface AppPage {
  path: string;
  element: ReactElement;
  permission: Permission;
}

export interface NavItem {
  to: string;
  label: string;
  icon: ReactNode;
  permission: Permission;
}

export interface NavSection {
  title?: string;
  items: NavItem[];
}

export interface AppDefinition {
  pages: AppPage[];
  nav: NavSection[];
}
