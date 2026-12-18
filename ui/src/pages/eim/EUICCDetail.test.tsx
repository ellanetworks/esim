import { afterEach, describe, expect, it, vi } from "vitest";
import {
  act,
  fireEvent,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import type { Auth } from "@/contexts/AuthContext";
import EUICCDetail from "@/pages/eim/EUICCDetail";
import {
  EID,
  ICCID,
  inventory,
  OTHER_ICCID,
  pkg,
  serveEim,
  type EimApi,
} from "@/test/eim";
import {
  adminAuth,
  networkManagerAuth,
  readOnlyAuth,
  renderWithClient,
} from "@/test/render";

const detail = (
  <MemoryRouter initialEntries={[`/euiccs/${EID}`]}>
    <Routes>
      <Route path="/euiccs" element={<h1>eUICC list</h1>} />
      <Route path="/euiccs/:eid" element={<EUICCDetail />} />
    </Routes>
  </MemoryRouter>
);

const renderDetail = (auth: Auth = adminAuth, api: EimApi = {}) => {
  const calls = serveEim(api);
  renderWithClient(detail, auth);
  return calls;
};

const loaded = () => screen.findByRole("region", { name: "eUICC" });

const row = (label: string) =>
  within(screen.getByRole("region", { name: "eUICC" })).getByText(label)
    .nextElementSibling;

const choose = async (dialog: HTMLElement, label: RegExp, option: string) => {
  fireEvent.mouseDown(within(dialog).getByRole("combobox", { name: label }));
  fireEvent.click(await screen.findByRole("option", { name: option }));
};

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

describe("EUICCDetail", () => {
  it("shows the identity, certificates, profiles and packages", async () => {
    renderDetail();

    expect(
      await screen.findByRole("heading", {
        level: 1,
        name: new RegExp(`^eUICCs\\s*/\\s*${EID}$`),
      }),
    ).toBeInTheDocument();
    await loaded();
    expect(row("Counter value")).toHaveTextContent("3");
    expect(row("Association token")).toHaveTextContent("7");
    expect(row("Maximum package size")).toHaveTextContent("1024 bytes");
    const certs = screen.getByRole("region", {
      name: "Certificates and IPA data",
    });
    expect(
      within(certs).getByText("EUICCInfo1").nextElementSibling,
    ).toHaveTextContent("Not received");
    expect(
      within(certs).getByText("EUICCInfo2").nextElementSibling,
    ).toHaveTextContent("Received");
    expect(screen.getByLabelText("eUICC certificate PEM")).toHaveTextContent(
      /^MIIB$/,
    );
    expect(
      screen.getByRole("button", { name: "Copy eUICC certificate PEM" }),
    ).toBeInTheDocument();

    const profiles = await screen.findByRole("table", { name: "Profiles" });
    await waitFor(() => expect(profiles).toHaveTextContent(ICCID));
    expect(profiles).toHaveTextContent("Ella IoT");
    expect(profiles).toHaveTextContent("Operational");
    expect(profiles).toHaveTextContent("Enabled");
    expect(
      screen.getByText(/^Last known state, as of .+\. Last full list .+\.$/),
    ).toBeInTheDocument();

    const packages = screen.getByRole("table", { name: "Packages" });
    await waitFor(() =>
      expect(within(packages).getAllByRole("row")).toHaveLength(5),
    );
    expect(within(packages).getByRole("link", { name: "3" })).toHaveAttribute(
      "href",
      "/packages/3",
    );
    const cancels = within(packages).getAllByRole("button", {
      name: /^Cancel package/,
    });
    expect(cancels.map((b) => b.getAttribute("aria-label"))).toEqual([
      "Cancel package 4",
      "Cancel package 3",
      "Cancel package 2",
      "Cancel package 1",
    ]);
    expect(cancels.map((b) => (b as HTMLButtonElement).disabled)).toEqual([
      false,
      false,
      true,
      true,
    ]);
    expect(
      within(packages).getAllByLabelText(
        "Only queued or delivered packages and downloads in progress can be cancelled.",
      ),
    ).toHaveLength(2);
    const section = screen.getByRole("region", { name: "Packages" });
    expect(within(section).queryByRole("combobox")).not.toBeInTheDocument();
    expect(
      within(section).getByRole("link", { name: "All packages of this eUICC" }),
    ).toHaveAttribute("href", `/packages?eid=${EID}`);
  });

  it("says why a package failed", async () => {
    renderDetail();

    const packages = await screen.findByRole("table", { name: "Packages" });
    const tr = (
      await within(packages).findByRole("link", { name: "1" })
    ).closest("tr") as HTMLElement;
    expect(tr).toHaveTextContent("No result after 3 deliveries");
  });

  it("lets a delivered package be cancelled, and warns that it may still run", async () => {
    renderDetail(adminAuth, {
      packages: [pkg(5, { state: "delivered" })],
    });

    const cancel = await screen.findByRole("button", {
      name: "Cancel package 5",
    });
    await waitFor(() => expect(cancel).toBeEnabled());
    fireEvent.click(cancel);
    expect(
      screen.getByRole("dialog", { name: "Cancel Package" }),
    ).toHaveTextContent(
      "The device may already have received it, and may still run it.",
    );
  });

  it("blocks queueing on an eUICC that removed this eIM", async () => {
    renderDetail(adminAuth, {
      euiccPatch: {
        associated: false,
        disassociated_at: "2026-12-03T10:00:00.000Z",
      },
    });

    await loaded();
    expect(
      screen.getByText(/^This eIM was removed from the device on .+\./),
    ).toBeInTheDocument();
    await screen.findByRole("button", { name: `Disable profile ${ICCID}` });
    for (const label of [
      "Device Settings",
      "Manage eIMs",
      "Refresh profiles",
      "Download a Profile",
      `Disable profile ${ICCID}`,
      `Enable profile ${OTHER_ICCID}`,
    ]) {
      expect(screen.getByRole("button", { name: label })).toBeDisabled();
    }
    expect(
      screen.getAllByLabelText(
        "This eIM is no longer an eIM of the device. Register the eUICC again after re-adding it.",
      ).length,
    ).toBeGreaterThanOrEqual(4);
    expect(screen.getByRole("button", { name: "Delete" })).toBeEnabled();

    fireEvent.click(screen.getByRole("button", { name: "Register again" }));
    const dialog = screen.getByRole("dialog", { name: "Register eUICC" });
    expect(within(dialog).getByRole("textbox", { name: /^EID/ })).toHaveValue(
      EID,
    );
  });

  it("says when no profile is known yet", async () => {
    renderDetail(adminAuth, { profiles: { profiles: [] } });

    const profiles = await screen.findByRole("table", { name: "Profiles" });
    expect(profiles).toHaveTextContent(
      "No profiles known yet. Refresh to list them.",
    );
  });

  it("shows unknown profile values as a dash", async () => {
    renderDetail(adminAuth, {
      profiles: {
        profiles: [
          {
            iccid: ICCID,
            state: null,
            fallback_attribute: null,
            updated_at: "2026-12-02T09:05:00.000Z",
            source: "download",
            source_package_id: 4,
            pending: [],
          },
        ],
      },
    });

    const profiles = await screen.findByRole("table", { name: "Profiles" });
    const cells = await within(profiles).findAllByRole("cell");
    expect(cells.slice(1, 7).map((c) => c.textContent)).toEqual([
      "—",
      "—",
      "—",
      "—",
      "—",
      "—",
    ]);
    expect(screen.queryByText(/Last full list/)).not.toBeInTheDocument();
  });

  it("shows a queued set fallback on the row, and blocks the row", async () => {
    renderDetail();

    fireEvent.click(
      await screen.findByRole("button", {
        name: `Set fallback for profile ${OTHER_ICCID}`,
      }),
    );
    fireEvent.click(
      within(
        screen.getByRole("dialog", { name: "Set Fallback Attribute" }),
      ).getByRole("button", { name: "Queue" }),
    );

    await waitFor(() =>
      expect(screen.queryByRole("dialog")).not.toBeInTheDocument(),
    );
    const profiles = screen.getByRole("table", { name: "Profiles" });
    const tr = within(profiles).getByText(OTHER_ICCID).closest("tr")!;
    expect(
      await within(tr as HTMLElement).findByText(/Set fallback queued/),
    ).toBeInTheDocument();
    expect(
      within(tr as HTMLElement).getByRole("link", { name: "package 9" }),
    ).toHaveAttribute("href", "/packages/9");
    for (const b of within(tr as HTMLElement).getAllByRole("button")) {
      expect(b).toBeDisabled();
    }
    expect(
      screen.getByLabelText(
        `Enable profile ${OTHER_ICCID}: A command for this profile is already queued.`,
      ),
    ).toBeInTheDocument();
  });

  it("shows the profile actions that fit the state of each row", async () => {
    renderDetail();

    const profiles = await screen.findByRole("table", { name: "Profiles" });
    await waitFor(() => expect(profiles).toHaveTextContent(OTHER_ICCID));
    const labels = (iccid: string) =>
      within(within(profiles).getByText(iccid).closest("tr") as HTMLElement)
        .getAllByRole("button")
        .map((b) => b.getAttribute("aria-label"));
    const disabled = (iccid: string) =>
      within(within(profiles).getByText(iccid).closest("tr") as HTMLElement)
        .getAllByRole("button")
        .map((b) => (b as HTMLButtonElement).disabled);
    expect(labels(ICCID)).toEqual([
      `Enable profile ${ICCID}`,
      `Disable profile ${ICCID}`,
      `Unset fallback for profile ${ICCID}`,
      `Delete profile ${ICCID}`,
    ]);
    expect(disabled(ICCID)).toEqual([true, false, false, true]);
    expect(labels(OTHER_ICCID)).toEqual([
      `Enable profile ${OTHER_ICCID}`,
      `Disable profile ${OTHER_ICCID}`,
      `Set fallback for profile ${OTHER_ICCID}`,
      `Delete profile ${OTHER_ICCID}`,
    ]);
    expect(disabled(OTHER_ICCID)).toEqual([false, true, false, false]);
    expect(
      screen.getByLabelText(`Enable profile ${ICCID}: The profile is enabled.`),
    ).toContainElement(
      screen.getByRole("button", { name: `Enable profile ${ICCID}` }),
    );
    expect(
      screen.getByLabelText(
        `Delete profile ${ICCID}: Disable the profile before deleting it.`,
      ),
    ).toContainElement(
      screen.getByRole("button", { name: `Delete profile ${ICCID}` }),
    );
    expect(
      screen.getByLabelText(
        `Disable profile ${OTHER_ICCID}: The profile is disabled.`,
      ),
    ).toContainElement(
      screen.getByRole("button", { name: `Disable profile ${OTHER_ICCID}` }),
    );
  });

  it("queues an enable with rollback from the profile row", async () => {
    const calls = renderDetail();

    fireEvent.click(
      await screen.findByRole("button", {
        name: `Enable profile ${OTHER_ICCID}`,
      }),
    );
    const dialog = screen.getByRole("dialog", { name: "Enable Profile" });
    fireEvent.click(
      within(dialog).getByRole("checkbox", { name: /Roll back/ }),
    );
    fireEvent.click(within(dialog).getByRole("button", { name: "Queue" }));

    expect(
      await screen.findByText("PSMO queued in package 9."),
    ).toBeInTheDocument();
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    expect(calls.filter((c) => c.method === "POST")).toEqual([
      {
        method: "POST",
        path: `/api/v1/euiccs/${EID}/psmos`,
        body: { psmos: [{ enable: { iccid: OTHER_ICCID, rollback: true } }] },
      },
    ]);
  });

  it.each([
    [
      `Disable profile ${ICCID}`,
      "Disable Profile",
      "Queue",
      { disable: { iccid: ICCID } },
    ],
    [
      `Unset fallback for profile ${ICCID}`,
      "Unset Fallback Attribute",
      "Queue",
      { unset_fallback_attribute: {} },
    ],
    [
      `Set fallback for profile ${OTHER_ICCID}`,
      "Set Fallback Attribute",
      "Queue",
      { set_fallback_attribute: { iccid: OTHER_ICCID } },
    ],
    [
      `Delete profile ${OTHER_ICCID}`,
      "Delete Profile",
      "Delete",
      { delete: { iccid: OTHER_ICCID } },
    ],
  ])("queues %s", async (button, title, confirm, psmo) => {
    const calls = renderDetail();

    fireEvent.click(await screen.findByRole("button", { name: button }));
    fireEvent.click(
      within(screen.getByRole("dialog", { name: title })).getByRole("button", {
        name: confirm,
      }),
    );

    await waitFor(() =>
      expect(screen.queryByRole("dialog")).not.toBeInTheDocument(),
    );
    expect(calls.at(-1)?.body).toEqual({ psmos: [psmo] });
  });

  it("refreshes the profiles with a List profiles PSMO", async () => {
    const calls = renderDetail();

    await loaded();
    fireEvent.click(screen.getByRole("button", { name: "Refresh profiles" }));

    expect(
      await screen.findByText("PSMO queued in package 9."),
    ).toBeInTheDocument();
    expect(calls.at(-1)?.body).toEqual({
      psmos: [{ list_profile_info: {} }],
    });
  });

  it("fetches the profiles again when a package finishes between polls", async () => {
    vi.useFakeTimers({ toFake: ["setInterval", "clearInterval"] });
    const queued = pkg(9, { state: "queued" });
    const profiles = inventory();
    profiles.profiles[1].pending.push({
      package_id: 9,
      operation: "enable",
      state: "queued",
    });
    serveEim({ packages: [queued], profiles });
    const { client } = renderWithClient(detail);

    const table = await screen.findByRole("table", { name: "Profiles" });
    const otherRow = () =>
      within(table).getByText(OTHER_ICCID).closest("tr") as HTMLElement;
    expect(await within(table).findByText(/Enable queued/)).toBeInTheDocument();
    expect(otherRow()).toHaveTextContent("Disabled");

    queued.state = "done";
    profiles.profiles = inventory().profiles;
    profiles.profiles[0].state = "disabled";
    profiles.profiles[1].state = "enabled";
    await act(() =>
      client.refetchQueries({ queryKey: ["eimPackages", "euicc", EID] }),
    );

    await waitFor(() => expect(otherRow()).toHaveTextContent("Enabled"));
    expect(within(table).queryByText(/Enable queued/)).not.toBeInTheDocument();
  });

  it("offers only the device settings in Device Settings", async () => {
    renderDetail();

    await loaded();
    fireEvent.click(screen.getByRole("button", { name: "Device Settings" }));
    const dialog = screen.getByRole("dialog", { name: "Device Settings" });
    fireEvent.mouseDown(
      within(dialog).getByRole("combobox", { name: /^Setting/ }),
    );
    expect(
      (await screen.findAllByRole("option")).map((o) => o.textContent),
    ).toEqual(["Configure immediate enable", "Set default SM-DP+ address"]);
  });

  it("queues a default SM-DP+ address from Device Settings", async () => {
    const calls = renderDetail();

    await loaded();
    fireEvent.click(screen.getByRole("button", { name: "Device Settings" }));
    const dialog = screen.getByRole("dialog", { name: "Device Settings" });
    await choose(dialog, /^Setting/, "Set default SM-DP+ address");
    const queue = within(dialog).getByRole("button", { name: "Queue" });
    expect(queue).toBeDisabled();
    fireEvent.change(
      within(dialog).getByRole("textbox", { name: /^SM-DP\+ address/ }),
      { target: { value: "smdp.example.com" } },
    );
    fireEvent.click(queue);

    await waitFor(() =>
      expect(screen.queryByRole("dialog")).not.toBeInTheDocument(),
    );
    expect(calls.at(-1)?.body).toEqual({
      psmos: [{ set_default_dp_address: { address: "smdp.example.com" } }],
    });
  });

  it("queues an addEim eCO", async () => {
    const calls = renderDetail();

    await loaded();
    fireEvent.click(screen.getByRole("button", { name: "Manage eIMs" }));
    const dialog = screen.getByRole("dialog", { name: "Manage eIMs" });
    const queue = within(dialog).getByRole("button", { name: "Queue" });
    await choose(dialog, /^Operation/, "Add eIM");
    expect(queue).toBeDisabled();
    fireEvent.change(within(dialog).getByRole("textbox", { name: /^eIM ID/ }), {
      target: { value: "other.example.com" },
    });
    await choose(dialog, /^eIM ID type/, "FQDN");
    fireEvent.change(
      within(dialog).getByRole("textbox", { name: /^Counter value/ }),
      { target: { value: "1" } },
    );
    fireEvent.change(
      within(dialog).getByRole("textbox", { name: "eIM public key" }),
      { target: { value: "not a key" } },
    );
    expect(queue).toBeDisabled();
    fireEvent.change(
      within(dialog).getByRole("textbox", { name: "eIM public key" }),
      {
        target: {
          value: "-----BEGIN PUBLIC KEY-----\nMFkw\n-----END PUBLIC KEY-----",
        },
      },
    );
    fireEvent.click(
      within(dialog).getByRole("checkbox", { name: "Retrieval over HTTPS" }),
    );
    fireEvent.click(queue);

    expect(
      await screen.findByText("eCO queued in package 10."),
    ).toBeInTheDocument();
    expect(calls.at(-1)).toEqual({
      method: "POST",
      path: `/api/v1/euiccs/${EID}/ecos`,
      body: {
        ecos: [
          {
            add_eim: {
              eim_id: "other.example.com",
              eim_id_type: "fqdn",
              counter_value: 1,
              eim_public_key:
                "-----BEGIN PUBLIC KEY-----\nMFkw\n-----END PUBLIC KEY-----",
              eim_supported_protocols: ["retrieve_https"],
            },
          },
        ],
      },
    });
  });

  it("queues a download by activation code, and by SM-DP+ address", async () => {
    const calls = renderDetail();

    await loaded();
    fireEvent.click(screen.getByRole("button", { name: "Download a Profile" }));
    let dialog = screen.getByRole("dialog", { name: "Download a Profile" });
    const code = within(dialog).getByRole("textbox", {
      name: /^Activation code/,
    });
    fireEvent.change(code, { target: { value: "2$x" } });
    expect(
      within(dialog).getByRole("button", { name: "Queue" }),
    ).toBeDisabled();
    fireEvent.change(code, {
      target: { value: "1$smdp.example.com$ABC" },
    });
    fireEvent.click(within(dialog).getByRole("button", { name: "Queue" }));
    expect(
      await screen.findByText("Profile download queued in package 12."),
    ).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Download a Profile" }));
    dialog = screen.getByRole("dialog", { name: "Download a Profile" });
    fireEvent.click(
      within(dialog).getByRole("radio", {
        name: "SM-DP+ address and matching ID",
      }),
    );
    fireEvent.change(
      within(dialog).getByRole("textbox", { name: /^SM-DP\+ address/ }),
      { target: { value: "smdp.example.com" } },
    );
    fireEvent.click(within(dialog).getByRole("button", { name: "Queue" }));
    await waitFor(() =>
      expect(screen.queryByRole("dialog")).not.toBeInTheDocument(),
    );

    expect(
      calls.filter((c) => c.path.endsWith("/downloads")).map((c) => c.body),
    ).toEqual([
      { activation_code: "1$smdp.example.com$ABC" },
      { smdp_address: "smdp.example.com" },
    ]);
  });

  it("cancels a queued download after confirmation", async () => {
    const calls = renderDetail(networkManagerAuth);

    const packages = await screen.findByRole("table", { name: "Packages" });
    fireEvent.click(
      await within(packages).findByRole("button", {
        name: "Cancel package 4",
      }),
    );
    const dialog = screen.getByRole("dialog", { name: "Cancel Package" });
    fireEvent.click(
      within(dialog).getByRole("button", { name: "Cancel package" }),
    );

    expect(await screen.findByText("Package 4 cancelled.")).toBeInTheDocument();
    expect(calls.filter((c) => c.path.endsWith("/cancel"))).toEqual([
      { method: "POST", path: "/api/v1/packages/4/cancel" },
    ]);
  });

  it("explains why a busy eUICC cannot be deleted", async () => {
    renderDetail(adminAuth, { deleteStatus: 409 });

    await loaded();
    fireEvent.click(screen.getByRole("button", { name: "Delete" }));
    fireEvent.click(
      within(screen.getByRole("dialog", { name: "Delete eUICC" })).getByRole(
        "button",
        { name: "Delete" },
      ),
    );

    expect(
      await screen.findByText(
        "Cannot delete the eUICC: The eUICC has eIM Packages that are queued or waiting for a result. Wait for them to finish, or cancel them.",
      ),
    ).toBeInTheDocument();
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
  });

  it("deletes an idle eUICC and goes back to the list", async () => {
    const calls = renderDetail();

    await loaded();
    fireEvent.click(screen.getByRole("button", { name: "Delete" }));
    fireEvent.click(
      within(screen.getByRole("dialog", { name: "Delete eUICC" })).getByRole(
        "button",
        { name: "Delete" },
      ),
    );

    expect(
      await screen.findByRole("heading", { name: "eUICC list" }),
    ).toBeInTheDocument();
    expect(calls.at(-1)).toEqual({
      method: "DELETE",
      path: `/api/v1/euiccs/${EID}`,
    });
  });

  it.each([
    ["Admin", adminAuth, []],
    ["Network Manager", networkManagerAuth, ["Manage eIMs"]],
    [
      "Read Only",
      readOnlyAuth,
      [
        "Refresh profiles",
        "Download a Profile",
        "Device Settings",
        "Manage eIMs",
        "Delete",
        `Disable profile ${ICCID}`,
        `Delete profile ${OTHER_ICCID}`,
      ],
    ],
  ])("gates the actions of a %s", async (_name, auth, disabled) => {
    renderDetail(auth);

    await loaded();
    await screen.findByRole("button", { name: `Disable profile ${ICCID}` });
    for (const label of [
      "Refresh profiles",
      "Download a Profile",
      "Device Settings",
      "Manage eIMs",
      "Delete",
      `Disable profile ${ICCID}`,
      `Delete profile ${OTHER_ICCID}`,
    ]) {
      const button = screen.getByRole("button", { name: label });
      if (disabled.includes(label)) expect(button).toBeDisabled();
      else expect(button).toBeEnabled();
    }
    if (disabled.includes("Manage eIMs")) {
      expect(
        screen.getByLabelText("Only Admins can queue eCOs."),
      ).toContainElement(screen.getByRole("button", { name: "Manage eIMs" }));
    }
    const packages = screen.getByRole("table", { name: "Packages" });
    const cancel = await within(packages).findByRole("button", {
      name: "Cancel package 4",
    });
    if (auth === readOnlyAuth) expect(cancel).toBeDisabled();
    else expect(cancel).toBeEnabled();
  });
});
