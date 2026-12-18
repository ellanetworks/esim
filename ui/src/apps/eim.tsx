import {
  Badge as BadgeIcon,
  Inventory2 as Inventory2Icon,
  SimCard as SimCardIcon,
} from "@mui/icons-material";
import { platformNav, platformPages } from "@/apps/platform";
import type { AppDefinition } from "@/apps/types";
import EimIdentity from "@/pages/eim/EimIdentity";
import EimPackageDetail from "@/pages/eim/EimPackageDetail";
import EimPackages from "@/pages/eim/EimPackages";
import EUICCDetail from "@/pages/eim/EUICCDetail";
import EUICCs from "@/pages/eim/EUICCs";

export const eim: AppDefinition = {
  pages: [
    { path: "/euiccs", element: <EUICCs />, permission: "euicc:read" },
    {
      path: "/euiccs/:eid",
      element: <EUICCDetail />,
      permission: "euicc:read",
    },
    {
      path: "/packages",
      element: <EimPackages />,
      permission: "eim_package:read",
    },
    {
      path: "/packages/:id",
      element: <EimPackageDetail />,
      permission: "eim_package:read",
    },
    { path: "/eim", element: <EimIdentity />, permission: "eim:read" },
    ...platformPages,
  ],
  nav: [
    {
      items: [
        {
          to: "/euiccs",
          label: "eUICCs",
          icon: <SimCardIcon color="primary" />,
          permission: "euicc:read",
        },
        {
          to: "/packages",
          label: "Packages",
          icon: <Inventory2Icon color="primary" />,
          permission: "eim_package:read",
        },
      ],
    },
    {
      title: "System",
      items: [
        {
          to: "/eim",
          label: "eIM Identity",
          icon: <BadgeIcon color="primary" />,
          permission: "eim:read",
        },
        ...platformNav,
      ],
    },
  ],
};
