import {
  Dashboard as DashboardIcon,
  Hub as HubIcon,
  SimCard as SimCardIcon,
  SimCardDownload as SimCardDownloadIcon,
} from "@mui/icons-material";
import { platformNav, platformPages } from "@/apps/platform";
import type { AppDefinition } from "@/apps/types";
import Dashboard from "@/pages/Dashboard";
import ES2PlusClientDetail from "@/pages/ES2PlusClientDetail";
import ES2PlusClients from "@/pages/ES2PlusClients";
import EsimProfileDetail from "@/pages/EsimProfileDetail";
import EsimProfiles from "@/pages/EsimProfiles";
import ProfileTypeDetail from "@/pages/ProfileTypeDetail";
import ProfileTypes from "@/pages/ProfileTypes";

export const esim: AppDefinition = {
  pages: [
    { path: "/dashboard", element: <Dashboard />, permission: "profile:read" },
    ...platformPages.slice(0, 3),
    {
      path: "/es2plus-clients",
      element: <ES2PlusClients />,
      permission: "es2plus_client:read",
    },
    {
      path: "/es2plus-clients/:name",
      element: <ES2PlusClientDetail />,
      permission: "es2plus_client:read",
    },
    ...platformPages.slice(3),
    {
      path: "/profile-types",
      element: <ProfileTypes />,
      permission: "profile_type:read",
    },
    {
      path: "/profile-types/:name",
      element: <ProfileTypeDetail />,
      permission: "profile_type:read",
    },
    {
      path: "/profiles",
      element: <EsimProfiles />,
      permission: "profile:read",
    },
    {
      path: "/profiles/:iccid",
      element: <EsimProfileDetail />,
      permission: "profile:read",
    },
  ],
  nav: [
    {
      items: [
        {
          to: "/dashboard",
          label: "Dashboard",
          icon: <DashboardIcon color="primary" />,
          permission: "profile:read",
        },
        {
          to: "/profiles",
          label: "Profiles",
          icon: <SimCardDownloadIcon color="primary" />,
          permission: "profile:read",
        },
        {
          to: "/profile-types",
          label: "Profile Types",
          icon: <SimCardIcon color="primary" />,
          permission: "profile_type:read",
        },
      ],
    },
    {
      title: "System",
      items: [
        {
          to: "/es2plus-clients",
          label: "ES2+ Clients",
          icon: <HubIcon color="primary" />,
          permission: "es2plus_client:read",
        },
        ...platformNav,
      ],
    },
  ],
};
