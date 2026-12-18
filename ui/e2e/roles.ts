import { AUTH_DIR, RoleID } from "./api";

export const ROLE_PASSWORD = "E2eRolePassw0rd!";

export const ROLES = {
  "Read Only": {
    email: "e2e-readonly@ellanetworks.com",
    roleId: RoleID.ReadOnly,
    session: `${AUTH_DIR}/readonly.json`,
  },
  "Network Manager": {
    email: "e2e-netmanager@ellanetworks.com",
    roleId: RoleID.NetworkManager,
    session: `${AUTH_DIR}/network-manager.json`,
  },
} as const;

export const AUDITOR = {
  email: "e2e-auditor@ellanetworks.com",
  roleId: RoleID.Auditor,
  session: `${AUTH_DIR}/auditor.json`,
} as const;
