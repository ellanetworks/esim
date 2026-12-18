import { expect, test } from "@playwright/test";
import { assertNoA11yViolations } from "../../a11y";
import { ADMIN_EMAIL, ADMIN_PASSWORD, isInitialized } from "../../api";

test("a new eIM creates its first admin, who lands on the eUICCs", async ({
  page,
  request,
}) => {
  test.skip(await isInitialized(request), "The eIM is already initialized.");

  const status = await (await request.get("/api/v1/status")).json();
  expect(status.result).not.toHaveProperty("smdp_address");

  await page.goto("/");
  await expect(page).toHaveURL(/\/initialize$/);
  await expect(
    page.getByRole("heading", { name: "Initialize Ella eIM" }),
  ).toBeVisible();
  await expect(page).toHaveTitle("Initialize Ella eIM · Ella eIM");
  await assertNoA11yViolations(page, "Initialize");

  await page.getByLabel(/^Email/).fill(ADMIN_EMAIL);
  await page.getByLabel(/^Password/).fill(ADMIN_PASSWORD);
  await page.getByRole("button", { name: "Create" }).click();

  await expect(page).toHaveURL(/\/euiccs$/);
  await expect(
    page.getByRole("heading", { level: 1, name: "eUICCs (0)" }),
  ).toBeVisible();
  await expect(
    page.getByRole("navigation", { name: "Main" }).getByRole("link"),
  ).toHaveText([
    "eUICCs",
    "Packages",
    "eIM Identity",
    "Users",
    "Single Sign-On",
    "Audit Logs",
  ]);
});
