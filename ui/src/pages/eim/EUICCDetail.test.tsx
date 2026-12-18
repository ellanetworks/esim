import { afterEach, describe, expect, it, vi } from "vitest";
import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import type { Auth } from "@/contexts/AuthContext";
import EUICCDetail from "@/pages/eim/EUICCDetail";
import { EID, ICCID, serveEim, type EimApi } from "@/test/eim";
import {
  adminAuth,
  networkManagerAuth,
  readOnlyAuth,
  renderWithClient,
} from "@/test/render";

const renderDetail = (auth: Auth = adminAuth, api: EimApi = {}) => {
  const calls = serveEim(api);
  renderWithClient(
    <MemoryRouter initialEntries={[`/euiccs/${EID}`]}>
      <Routes>
        <Route path="/euiccs" element={<h1>eUICC list</h1>} />
        <Route path="/euiccs/:eid" element={<EUICCDetail />} />
      </Routes>
    </MemoryRouter>,
    auth,
  );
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
      "BEGIN CERTIFICATE",
    );

    const profiles = await screen.findByRole("table", { name: "Profiles" });
    await waitFor(() => expect(profiles).toHaveTextContent(ICCID));
    expect(profiles).toHaveTextContent("Ella IoT");
    expect(profiles).toHaveTextContent("Operational");
    expect(profiles).toHaveTextContent("Enabled");
    expect(
      screen.getByText(/verified list profiles result of package 2/),
    ).toBeInTheDocument();

    const pending = screen.getByRole("table", { name: "Pending packages" });
    await waitFor(() =>
      expect(within(pending).getAllByRole("row")).toHaveLength(3),
    );
    expect(within(pending).getByRole("link", { name: "3" })).toHaveAttribute(
      "href",
      "/packages/3",
    );

    const downloads = screen.getByRole("table", { name: "Downloads" });
    await waitFor(() => expect(downloads).toHaveTextContent("Queued"));
    expect(
      within(downloads).getByRole("button", { name: "Cancel package 4" }),
    ).toBeEnabled();

    const history = screen.getByRole("table", { name: "History" });
    await waitFor(() =>
      expect(within(history).getAllByRole("row")).toHaveLength(5),
    );
    expect(
      within(history).queryByRole("button", { name: /^Cancel/ }),
    ).not.toBeInTheDocument();
  });

  it("says when no verified profile list exists", async () => {
    renderDetail(adminAuth, { packages: [] });

    const profiles = await screen.findByRole("table", { name: "Profiles" });
    expect(profiles).toHaveTextContent(
      "No verified profile list yet. Queue a List profiles PSMO.",
    );
  });

  it("queues an enable with rollback", async () => {
    const calls = renderDetail();

    await loaded();
    fireEvent.click(screen.getByRole("button", { name: "Queue PSMO" }));
    const dialog = screen.getByRole("dialog", { name: "Queue PSMO" });
    const queue = within(dialog).getByRole("button", { name: "Queue" });
    expect(queue).toBeEnabled();

    await choose(dialog, /^Operation/, "Enable profile");
    expect(queue).toBeDisabled();
    fireEvent.change(within(dialog).getByRole("textbox", { name: /^ICCID/ }), {
      target: { value: "1234" },
    });
    expect(
      within(dialog).getByText("18 to 20 digits, starting with 89."),
    ).toBeInTheDocument();
    fireEvent.change(within(dialog).getByRole("textbox", { name: /^ICCID/ }), {
      target: { value: ICCID },
    });
    fireEvent.click(
      within(dialog).getByRole("checkbox", { name: /Roll back/ }),
    );
    fireEvent.click(queue);

    expect(
      await screen.findByText("PSMO queued in package 9."),
    ).toBeInTheDocument();
    expect(calls.filter((c) => c.method === "POST")).toEqual([
      {
        method: "POST",
        path: `/api/v1/euiccs/${EID}/psmos`,
        body: { psmos: [{ enable: { iccid: ICCID, rollback: true } }] },
      },
    ]);
  });

  it.each([
    ["Get rules authorisation table", { get_rat: {} }],
    ["Unset fallback attribute", { unset_fallback_attribute: {} }],
    ["List profiles", { list_profile_info: {} }],
  ])("queues %s", async (label, psmo) => {
    const calls = renderDetail();

    await loaded();
    fireEvent.click(screen.getByRole("button", { name: "Queue PSMO" }));
    const dialog = screen.getByRole("dialog", { name: "Queue PSMO" });
    await choose(dialog, /^Operation/, label);
    fireEvent.click(within(dialog).getByRole("button", { name: "Queue" }));

    await waitFor(() =>
      expect(screen.queryByRole("dialog")).not.toBeInTheDocument(),
    );
    expect(calls.at(-1)?.body).toEqual({ psmos: [psmo] });
  });

  it("queues a list of the operational profiles with tags", async () => {
    const calls = renderDetail();

    await loaded();
    fireEvent.click(screen.getByRole("button", { name: "Queue PSMO" }));
    const dialog = screen.getByRole("dialog", { name: "Queue PSMO" });
    await choose(dialog, /^Profiles/, "One profile class");
    fireEvent.change(within(dialog).getByRole("textbox", { name: "Tags" }), {
      target: { value: "5A9F70" },
    });
    fireEvent.click(within(dialog).getByRole("button", { name: "Queue" }));

    await waitFor(() =>
      expect(screen.queryByRole("dialog")).not.toBeInTheDocument(),
    );
    expect(calls.at(-1)?.body).toEqual({
      psmos: [
        { list_profile_info: { profile_class: "operational", tags: "5A9F70" } },
      ],
    });
  });

  it("queues an addEim eCO", async () => {
    const calls = renderDetail();

    await loaded();
    fireEvent.click(screen.getByRole("button", { name: "Queue eCO" }));
    const dialog = screen.getByRole("dialog", { name: "Queue eCO" });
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

    const downloads = await screen.findByRole("table", { name: "Downloads" });
    fireEvent.click(
      await within(downloads).findByRole("button", {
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
    ["Network Manager", networkManagerAuth, ["Queue eCO"]],
    [
      "Read Only",
      readOnlyAuth,
      ["Download a Profile", "Queue PSMO", "Queue eCO", "Delete"],
    ],
  ])("gates the actions of a %s", async (_name, auth, disabled) => {
    renderDetail(auth);

    await loaded();
    for (const label of [
      "Download a Profile",
      "Queue PSMO",
      "Queue eCO",
      "Delete",
    ]) {
      const button = screen.getByRole("button", { name: label });
      if (disabled.includes(label)) expect(button).toBeDisabled();
      else expect(button).toBeEnabled();
    }
    if (disabled.includes("Queue eCO")) {
      expect(
        screen.getByLabelText("Only Admins can queue eCOs."),
      ).toContainElement(screen.getByRole("button", { name: "Queue eCO" }));
    }
    const downloads = screen.getByRole("table", { name: "Downloads" });
    const cancel = await within(downloads).findByRole("button", {
      name: "Cancel package 4",
    });
    if (auth === readOnlyAuth) expect(cancel).toBeDisabled();
    else expect(cancel).toBeEnabled();
  });
});
