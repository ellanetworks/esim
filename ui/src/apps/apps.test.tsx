import { describe, expect, it } from "vitest";
import { eim } from "@/apps/eim";
import { esim } from "@/apps/esim";
import type { AppDefinition } from "@/apps/types";
import { authFor } from "@/contexts/AuthContext";
import { RoleID } from "@/queries/users";

const navFor = (app: AppDefinition, role: RoleID) => {
  const auth = authFor("x@example.com", role);
  return app.nav.flatMap(({ items }) =>
    items.filter((i) => auth.can(i.permission)).map((i) => i.label),
  );
};

const homeFor = (app: AppDefinition, role: RoleID) => {
  const auth = authFor("x@example.com", role);
  return app.pages.find((p) => auth.can(p.permission))?.path;
};

describe("apps", () => {
  it.each([
    [
      RoleID.Admin,
      [
        "eUICCs",
        "Packages",
        "eIM Identity",
        "Users",
        "Single Sign-On",
        "Audit Logs",
      ],
      "/euiccs",
    ],
    [RoleID.ReadOnly, ["eUICCs", "Packages", "eIM Identity"], "/euiccs"],
    [RoleID.NetworkManager, ["eUICCs", "Packages", "eIM Identity"], "/euiccs"],
    [RoleID.Auditor, ["Audit Logs"], "/audit-logs"],
  ])("gives eIM role %i its pages", (role, nav, home) => {
    expect(navFor(eim, role)).toEqual(nav);
    expect(homeFor(eim, role)).toBe(home);
  });

  it("keeps the SM-DP+ pages and nav", () => {
    expect(navFor(esim, RoleID.Admin)).toEqual([
      "Dashboard",
      "Profiles",
      "Profile Types",
      "ES2+ Clients",
      "Users",
      "Single Sign-On",
      "Audit Logs",
    ]);
    expect(esim.pages.map((p) => p.path)).toEqual([
      "/dashboard",
      "/users",
      "/single-sign-on",
      "/users/:email",
      "/es2plus-clients",
      "/es2plus-clients/:name",
      "/audit-logs",
      "/profile-types",
      "/profile-types/:name",
      "/profiles",
      "/profiles/:iccid",
    ]);
  });

  it("shares the platform pages, and no app pages", () => {
    const eimPaths = eim.pages.map((p) => p.path);
    for (const path of ["/users", "/single-sign-on", "/audit-logs"]) {
      expect(eimPaths).toContain(path);
    }
    for (const path of ["/dashboard", "/profiles", "/es2plus-clients"]) {
      expect(eimPaths).not.toContain(path);
    }
  });
});
