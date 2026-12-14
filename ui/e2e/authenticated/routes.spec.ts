import { expect, test, type Page } from "@playwright/test";
import { assertNoA11yViolations } from "../a11y";
import {
  ADMIN_EMAIL,
  adminToken,
  ensureProfile,
  iccidWithCheckDigit,
} from "../api";

const PROFILE_TYPE = "e2e-routes-type";
const ICCID = iccidWithCheckDigit("8900010000000000002");

const ROUTES = [
  { label: "Dashboard", route: "/dashboard", heading: "Dashboard" },
  { label: "Users", route: "/users", heading: /^Users/ },
  {
    label: "User",
    route: `/users/${encodeURIComponent(ADMIN_EMAIL)}`,
    heading: new RegExp(`^Users\\s*/\\s*${ADMIN_EMAIL.replace(/\./g, "\\.")}$`),
  },
  { label: "Audit logs", route: "/audit-logs", heading: "Audit Logs" },
  {
    label: "Single Sign-On",
    route: "/single-sign-on",
    heading: "Single Sign-On",
  },
  { label: "Profile", route: "/profile", heading: "Profile" },
  {
    label: "Profile Types",
    route: "/profile-types",
    heading: /^Profile Types/,
  },
  {
    label: "Profile Type",
    route: `/profile-types/${PROFILE_TYPE}`,
    heading: new RegExp(`^Profile Types\\s*/\\s*${PROFILE_TYPE}$`),
  },
  { label: "Profiles", route: "/profiles", heading: /^Profiles/ },
  {
    label: "ES2+ Clients",
    route: "/es2plus-clients",
    heading: /^ES2\+ Clients/,
  },
  {
    label: "eSIM Profile",
    route: `/profiles/${ICCID}`,
    heading: new RegExp(`^Profiles\\s*/\\s*${ICCID}$`),
  },
] as const;

test.beforeAll(async ({ request }) => {
  await ensureProfile(
    request,
    await adminToken(request),
    ICCID,
    "001010000000002",
    PROFILE_TYPE,
  );
});

const settle = async (page: Page, heading: string | RegExp) => {
  await expect(
    page.getByRole("heading", { level: 1, name: heading }),
  ).toBeVisible();
  await expect(page.getByRole("progressbar")).toHaveCount(0, {
    timeout: 15_000,
  });
};

for (const { label, route, heading } of ROUTES) {
  test(`${label} renders`, async ({ page }) => {
    const pageErrors: string[] = [];
    page.on("pageerror", (error) => pageErrors.push(String(error)));

    await page.goto(route);
    await settle(page, heading);

    const body = (await page.locator("body").innerText()).trim();
    for (const placeholder of [
      /\bundefined\b/,
      /\bNaN\b/,
      /\[object Object\]/,
    ]) {
      expect(body, `${route} rendered a placeholder value`).not.toMatch(
        placeholder,
      );
    }

    expect(pageErrors, `${route} raised an uncaught error`).toEqual([]);

    await assertNoA11yViolations(page, label);
  });
}
