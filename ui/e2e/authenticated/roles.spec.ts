import { expect, test } from "@playwright/test";
import {
  adminToken,
  ensureES2PlusClient,
  ensureProfile,
  iccidWithCheckDigit,
} from "../api";
import { ROLES } from "../roles";

const PROFILE_TYPE = "e2e-roles-type";
const ICCID = iccidWithCheckDigit("8900010000000000003");
const CLIENT = "e2e-roles-client";

test.beforeAll(async ({ request }) => {
  const token = await adminToken(request);
  await ensureProfile(request, token, ICCID, "001010000000003", PROFILE_TYPE);
  await ensureES2PlusClient(request, token, CLIENT, "1.3.6.1.4.1.99999.102");
});

for (const [name, role] of Object.entries(ROLES)) {
  test.describe(name, () => {
    test.use({ storageState: role.session });

    test("lands on the Dashboard, and cannot open Users or Audit Logs", async ({
      page,
    }) => {
      await page.goto("/");

      await expect(page).toHaveURL(/\/dashboard$/);
      await expect(
        page.getByRole("heading", { level: 1, name: "Dashboard" }),
      ).toBeVisible();
      const links = page
        .getByRole("navigation", { name: "Main" })
        .getByRole("link");
      await expect(links).toHaveText([
        "Dashboard",
        "Profiles",
        "Profile Types",
        "ES2+ Clients",
      ]);

      await page.goto("/users");
      await expect(page).toHaveURL(/\/dashboard$/);

      await page.goto("/audit-logs");
      await expect(page).toHaveURL(/\/dashboard$/);

      await page.goto("/profile");
      await expect(page.getByText(name, { exact: true })).toBeVisible();
    });

    test(`${role.roleId === 2 ? "reads" : "changes"} profile types`, async ({
      page,
    }) => {
      const writes = role.roleId !== 2;
      const reason = "Your role cannot change profile types.";

      await page.goto("/profile-types");
      await expect(
        page.getByRole("link", { name: PROFILE_TYPE }),
      ).toBeVisible();
      const create = page.getByRole("button", { name: "Create" });
      await expect(create).toBeVisible();
      if (writes) await expect(create).toBeEnabled();
      else await expect(create).toBeDisabled();

      await page.goto(`/profile-types/${PROFILE_TYPE}`);
      await expect(page.getByText("ECIES Profile A")).toBeVisible();
      for (const label of [
        "Edit applications",
        "Edit service provider name",
        "Edit SMS",
        "Edit home networks",
        "Edit preferred roaming networks",
        "Edit forbidden networks",
        "Edit PIN policy",
        "Edit USIM services",
        "Edit ISIM services",
      ]) {
        const edit = page.getByRole("button", { name: label });
        await expect(edit).toBeVisible();
        if (writes) await expect(edit).toBeEnabled();
        else await expect(edit).toBeDisabled();
      }
      const del = page.getByRole("button", { name: "Delete" });
      await expect(del).toBeDisabled();
      await expect(
        page
          .getByLabel(writes ? /^Used by \d+ profiles?\.$/ : reason)
          .filter({ has: del }),
      ).toBeAttached();
    });

    test(`${role.roleId === 2 ? "reads" : "changes"} profiles`, async ({
      page,
    }) => {
      const writes = role.roleId !== 2;
      const enabled = async (label: string) => {
        const button = page.getByRole("button", { name: label, exact: true });
        await expect(button).toBeVisible();
        if (writes) await expect(button).toBeEnabled();
        else await expect(button).toBeDisabled();
      };

      await page.goto("/profiles");
      await expect(page.getByRole("link", { name: ICCID })).toBeVisible();
      await enabled("Create");

      await page.goto(`/profiles/${ICCID}`);
      await expect(
        page.getByRole("button", { name: "Reveal activation code" }),
      ).toBeDisabled();
      await expect(page.getByLabel("QR code not revealed")).toBeVisible();
      await expect(
        page.getByRole("button", { name: "Reveal codes" }),
      ).toBeDisabled();
      await enabled("Create");
      await enabled("Delete");
      await expect(
        page.getByRole("button", { name: "Cancel", exact: true }),
      ).toBeDisabled();
    });

    test("reads ES2+ clients", async ({ page }) => {
      const reason = "Your role cannot change ES2+ clients.";

      await page.goto("/es2plus-clients");
      const create = page.getByRole("button", { name: "Create", exact: true });
      await expect(create).toBeVisible();
      await expect(create).toBeDisabled();
      await create.locator("..").hover();
      await expect(page.getByRole("tooltip")).toContainText(reason);

      await page
        .getByRole("grid", { name: "ES2+ clients" })
        .getByRole("link", { name: CLIENT })
        .click();
      await expect(page).toHaveURL(new RegExp(`/es2plus-clients/${CLIENT}$`));
      await expect(
        page.getByRole("region", { name: "ES2+ Client", exact: true }),
      ).toContainText("1.3.6.1.4.1.99999.102");
      for (const label of ["Edit", "Delete"]) {
        const button = page.getByRole("button", { name: label, exact: true });
        await expect(button).toBeVisible();
        await expect(button).toBeDisabled();
        await expect(
          page.getByLabel(reason).filter({ has: button }),
        ).toBeAttached();
      }
    });
  });
}
