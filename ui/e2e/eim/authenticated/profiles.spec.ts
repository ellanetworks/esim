import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { expect, test, type APIRequestContext } from "@playwright/test";
import { assertNoA11yViolations } from "../../a11y";
import { adminToken, json, send } from "../../api";
import { euiccPath, resetEUICC } from "../api";

const ROOT = resolve(import.meta.dirname, "../../../..");
const BUILD =
  process.env.ELLA_E2E_BUILD_DIR ??
  resolve(import.meta.dirname, "../../.build/e2e-5070");
const EIM = join(BUILD, "server");
const PKI = join(ROOT, "internal/pki/testdata/variant_o");
const ESIPA_URL = `https://127.0.0.1:${process.env.ELLA_E2E_ESIPA_PORT ?? "5071"}`;
const ICCID = "8900010100000000017";
const ICCID_BYTES = [
  0x98, 0x00, 0x10, 0x10, 0x00, 0x00, 0x00, 0x00, 0x10, 0xf7,
];

test.describe.configure({ mode: "serial" });

let dir = "";
let state = "";
let eid = "";

const pem = (file: string) =>
  `-----BEGIN CERTIFICATE-----\n${(
    readFileSync(file)
      .toString("base64")
      .match(/.{1,64}/g) ?? []
  ).join("\n")}\n-----END CERTIFICATE-----\n`;

const sim = (...args: string[]) =>
  execFileSync(EIM, ["ipa-sim", ...args, "-state", state], {
    encoding: "utf8",
  });

const poll = () => sim("poll", "-eim", ESIPA_URL);

async function queue(
  request: APIRequestContext,
  token: string,
  psmo: unknown,
): Promise<number> {
  const response = await send(request, "post", `${euiccPath(eid)}/psmos`, {
    token,
    data: { psmos: [psmo] },
  });
  expect(response.ok()).toBe(true);
  return ((await response.json()) as { result: { id: number } }).result.id;
}

test.beforeAll(async ({ request }) => {
  dir = mkdtempSync(join(tmpdir(), "ella-ipa-sim-"));
  state = join(dir, "euicc.json");
  const created = sim(
    "init",
    "-euicc-cert",
    join(PKI, "CERT_EUICC_SIG_NIST.der"),
    "-euicc-key",
    join(ROOT, "internal/signer/testdata/SK_EUICC_SIG_NIST.pem"),
    "-eum-cert",
    join(PKI, "CERT_EUM_SIG_NIST.der"),
    "-ci-cert",
    join(PKI, "CERT_CI_SIG_NIST.pem"),
    "-force",
  );
  eid = /created the eUICC (\d{32})/.exec(created)?.[1] ?? "";
  expect(eid).toHaveLength(32);

  const saved = JSON.parse(readFileSync(state, "utf8"));
  saved.euicc.profiles = [
    {
      ICCID: ICCID_BYTES,
      ISDPAID: Buffer.from("A0000005591010FFFFFFFF8900001100", "hex").toString(
        "base64",
      ),
      Enabled: false,
      Class: 2,
      Nickname: "",
      ServiceProviderName: "Ella",
      Name: "Ella E2E",
      EcallIndication: false,
      FallbackAllowed: true,
      FallbackAttribute: false,
      Notifications: null,
    },
  ];
  writeFileSync(state, JSON.stringify(saved));

  const token = await adminToken(request);
  await resetEUICC(request, token, eid);
  const config = await json<{ hex: string }>(
    request,
    "post",
    "/api/v1/eim/configuration-data",
    {
      token,
      data: {
        trusted_tls_certificate: readFileSync(join(BUILD, "esipa.pem"), "utf8"),
      },
    },
  );
  writeFileSync(join(dir, "eim.hex"), config.hex);
  sim("add-eim", "-config-data", join(dir, "eim.hex"));
  const registered = await send(request, "post", "/api/v1/euiccs", {
    token,
    data: {
      eid,
      euicc_certificate: pem(join(PKI, "CERT_EUICC_SIG_NIST.der")),
      eum_certificate: pem(join(PKI, "CERT_EUM_SIG_NIST.der")),
    },
  });
  expect(registered.ok(), await registered.text()).toBe(true);
  poll();
  await queue(request, token, { list_profile_info: {} });
  poll();
});

test.afterAll(async ({ request }) => {
  await resetEUICC(request, await adminToken(request), eid);
  rmSync(dir, { recursive: true, force: true });
});

test("queues a set fallback from the profile row, and shows it pending until the result", async ({
  page,
}) => {
  await page.goto(`/euiccs/${eid}`);
  const profiles = page.getByRole("table", { name: "Profiles" });
  const row = profiles.getByRole("row").filter({ hasText: ICCID });
  await expect(row).toContainText("Ella E2E");
  await expect(row).toContainText("Disabled");
  await expect(row.getByRole("cell").nth(6)).toHaveText("No");
  await expect(page.getByText(/^Last known state, as of .+/)).toContainText(
    "Last full list",
  );
  await assertNoA11yViolations(page, "eUICC with profiles");

  await row
    .getByRole("button", { name: `Set fallback for profile ${ICCID}` })
    .click();
  await page
    .getByRole("dialog", { name: "Set Fallback Attribute" })
    .getByRole("button", { name: "Queue" })
    .click();
  await expect(page.getByText(/^PSMO queued in package \d+\.$/)).toBeVisible();
  const marker = row.getByText(/^Set fallback queued · package \d+$/);
  await expect(marker).toBeVisible();
  for (const label of ["Enable", "Disable", "Set fallback for", "Delete"]) {
    await expect(
      row.getByRole("button", { name: `${label} profile ${ICCID}` }),
    ).toBeDisabled();
  }
  await assertNoA11yViolations(page, "eUICC with a pending command");

  poll();
  await page.reload();
  await expect(row.getByRole("cell").nth(6)).toHaveText("Yes");
  await expect(marker).toHaveCount(0);
  await expect(
    row.getByRole("button", { name: `Unset fallback for profile ${ICCID}` }),
  ).toBeEnabled();
});
