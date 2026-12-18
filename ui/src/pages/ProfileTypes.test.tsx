import { afterEach, describe, expect, it, vi } from "vitest";
import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import ProfileTypeDetail from "@/pages/ProfileTypeDetail";
import ProfileTypes from "@/pages/ProfileTypes";
import type { ProfileType } from "@/queries/profile_types";
import { page } from "@/test/fixtures";
import type { Auth } from "@/contexts/AuthContext";
import {
  adminAuth,
  json,
  readOnlyAuth,
  renderWithClient,
  stubApi,
} from "@/test/render";

const defaultType: ProfileType = {
  name: "default",
  isim: true,
  suci_protection_scheme: "profile_a",
  spn: "Ella",
  smsc_address: "15550100",
  hplmnwact: [
    { mcc: "001", mnc: "01", access_technologies: ["ngran", "eutran"] },
  ],
  oplmnwact: [],
  fplmn: [{ mcc: "999", mnc: "99" }],
  usim_services: [2],
  isim_services: [],
  pin: { pin1_enabled: false, pin_attempts: 3, puk_attempts: 10 },
  allow_field_test_euiccs: true,
  metadata: {
    service_provider_name: "Ella",
    profile_name: "default",
    icon: "",
    profile_owner: false,
    profile_policy_rules: [],
    notifications: [
      {
        address: "smdp.example.com",
        events: ["enable", "disable", "delete"],
      },
    ],
  },
  profile_count: 0,
  created_at: "2026-12-01T12:00:00.000Z",
  updated_at: "2026-12-01T12:00:00.000Z",
};

const lte: ProfileType = {
  ...defaultType,
  name: "lte-only",
  isim: false,
  suci_protection_scheme: "none",
  spn: "",
  fplmn: [],
  usim_services: [],
  metadata: {
    ...defaultType.metadata,
    service_provider_name: "",
    profile_name: "lte-only",
    notifications: [],
  },
  profile_count: 2,
};

const { profile_count: _count, ...defaultSettings } = defaultType;
const {
  name: _name,
  created_at: _c,
  updated_at: _u,
  ...defaultBody
} = defaultSettings;

const serve = () => {
  const calls: { method: string; path: string; body?: unknown }[] = [];
  const record = (url: URL, init?: RequestInit) =>
    calls.push({
      method: String(init?.method),
      path: url.pathname,
      ...(init?.body ? { body: JSON.parse(String(init.body)) } : {}),
    });
  vi.stubGlobal(
    "fetch",
    vi.fn(
      stubApi({
        "/api/v1/profile-types": (url, init) => {
          if (init?.method === "POST") {
            record(url, init);
            return json(201, { result: { message: "created" } });
          }
          return json(200, { result: page([defaultType, lte]) });
        },
        "/api/v1/profile-types/default": (url, init) => {
          if (init?.method === "PUT" || init?.method === "DELETE") {
            record(url, init);
            return json(200, { result: { message: "ok" } });
          }
          return json(200, { result: defaultType });
        },
        "/api/v1/profile-types/lte-only": () => json(200, { result: lte }),
        "/api/v1/profile-types/private-5g": () =>
          json(200, { result: { ...defaultType, name: "private-5g" } }),
      }),
    ),
  );
  return calls;
};

const renderAt = (path: string, auth: Auth = adminAuth) =>
  renderWithClient(
    <MemoryRouter initialEntries={[path]}>
      <Routes>
        <Route path="/profile-types" element={<ProfileTypes />} />
        <Route path="/profile-types/:name" element={<ProfileTypeDetail />} />
      </Routes>
    </MemoryRouter>,
    auth,
  );

const row = (label: string) => screen.getByText(label).nextElementSibling;

const EDIT_BUTTONS = [
  "Edit applications",
  "Edit service provider name",
  "Edit SMS",
  "Edit home networks",
  "Edit preferred roaming networks",
  "Edit forbidden networks",
  "Edit PIN policy",
  "Edit download policy",
  "Edit device display",
  "Edit profile policy",
  "Edit notifications",
  "Edit USIM services",
  "Edit ISIM services",
];

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("ProfileTypes", () => {
  it("lists the profile types, each a link to its page and its profiles", async () => {
    serve();
    renderAt("/profile-types");

    expect(
      await screen.findByRole("heading", {
        level: 1,
        name: "Profile Types (2)",
      }),
    ).toBeInTheDocument();
    expect(
      await screen.findByRole("link", { name: "lte-only" }),
    ).toHaveAttribute("href", "/profile-types/lte-only");
    expect(
      screen.getByRole("columnheader", { name: "Profiles" }),
    ).toBeVisible();
    expect(screen.getByRole("link", { name: "2" })).toHaveAttribute(
      "href",
      "/profiles?profile_type=lte-only",
    );
    expect(screen.getByRole("link", { name: "0" })).toHaveAttribute(
      "href",
      "/profiles?profile_type=default",
    );
    expect(screen.getByText("USIM, ISIM")).toBeInTheDocument();
    expect(screen.getByText("ECIES Profile A")).toBeInTheDocument();
  });

  it("creates a profile type with a small dialog and opens it", async () => {
    const calls = serve();
    renderAt("/profile-types");

    fireEvent.click(await screen.findByRole("button", { name: "Create" }));
    const dialog = screen.getByRole("dialog", { name: "Create Profile Type" });
    const create = within(dialog).getByRole("button", { name: "Create" });
    expect(create).toBeDisabled();
    expect(within(dialog).queryByLabelText("PIN attempts")).toBeNull();

    fireEvent.change(within(dialog).getByRole("textbox", { name: /^Name/ }), {
      target: { value: "private-5g" },
    });
    fireEvent.click(within(dialog).getByLabelText("ISIM application"));
    fireEvent.mouseDown(
      within(dialog).getByRole("combobox", { name: "SUCI protection scheme" }),
    );
    fireEvent.click(screen.getByRole("option", { name: "ECIES Profile B" }));
    fireEvent.change(within(dialog).getByLabelText("Service provider name"), {
      target: { value: "Ella" },
    });
    expect(create).toBeDisabled();
    fireEvent.change(within(dialog).getByLabelText(/^SMSC address/), {
      target: { value: "15550100" },
    });
    expect(create).toBeEnabled();
    fireEvent.change(within(dialog).getByLabelText("Service provider name"), {
      target: { value: "Ella[1]" },
    });
    expect(create).toBeDisabled();
    expect(
      within(dialog).getByText(
        "At most 16 letters, digits, spaces or !\"#%&'()*+,-./:;<=>?",
      ),
    ).toBeInTheDocument();
    fireEvent.change(within(dialog).getByLabelText("Service provider name"), {
      target: { value: "Ella" },
    });
    fireEvent.click(create);

    expect(
      await screen.findByRole("heading", {
        level: 1,
        name: "Profile Types / private-5g",
      }),
    ).toBeInTheDocument();
    expect(calls).toEqual([
      {
        method: "POST",
        path: "/api/v1/profile-types",
        body: {
          name: "private-5g",
          isim: true,
          suci_protection_scheme: "profile_b",
          spn: "Ella",
          smsc_address: "15550100",
          pin: { pin1_enabled: false, pin_attempts: 3, puk_attempts: 10 },
          allow_field_test_euiccs: true,
        },
      },
    ]);
  });

  it("shows every card and row of a profile type, with — for empty values", async () => {
    serve();
    renderAt("/profile-types/lte-only");

    expect(await screen.findByText("USIM")).toBeInTheDocument();
    for (const title of [
      "Profile Content",
      "Profile Metadata",
      "Applications",
      "Service Provider Name",
      "SMS",
      "Home Networks (HPLMNwAcT)",
      "Preferred Roaming Networks (OPLMNwAcT)",
      "Forbidden Networks (FPLMN)",
      "PIN Policy",
      "Download Policy",
      "Field-Test eUICCs",
      "Device Display",
      "Profile Policy",
      "Notifications",
      "USIM Services",
      "ISIM Services",
    ]) {
      expect(
        screen.getByRole("heading", { level: 2, name: title }),
      ).toBeInTheDocument();
    }
    expect(row("Profiles")).toContainElement(
      screen.getByRole("link", { name: "2" }),
    );
    expect(screen.getByRole("link", { name: "2" })).toHaveAttribute(
      "href",
      "/profiles?profile_type=lte-only",
    );
    expect(screen.queryByText("Updated")).toBeNull();
    expect(row("EF.SPN")).toHaveTextContent(/^—$/);
    expect(row("Service provider name")).toHaveTextContent(/^—$/);
    expect(row("Icon")).toHaveTextContent(/^—$/);
    expect(row("Profile owner")).toHaveTextContent("Not included");
    expect(row("Disabling (PPR1)")).toHaveTextContent("Allowed");
    expect(
      screen.getByRole("table", { name: "Notifications" }),
    ).toHaveTextContent("No notifications.");
    for (const name of ["Preferred roaming networks", "Forbidden networks"]) {
      expect(screen.getByRole("table", { name })).toHaveTextContent(
        "No networks yet.",
      );
    }
    for (const name of ["USIM services", "ISIM services"]) {
      expect(screen.getByRole("table", { name })).toHaveTextContent(
        "No services yet.",
      );
    }
    const isim = screen.getByRole("button", { name: "Edit ISIM services" });
    expect(isim).toBeDisabled();
    expect(isim.parentElement).toHaveAttribute(
      "aria-label",
      "The profile type has no ISIM.",
    );
  });

  it("edits each card with the full settings of the profile type", async () => {
    const calls = serve();
    renderAt("/profile-types/default");

    const home = await screen.findByRole("table", { name: "Home networks" });
    expect(within(home).getByText("LTE")).toBeInTheDocument();
    expect(within(home).getByText("5G")).toBeInTheDocument();
    expect(
      within(
        screen.getByRole("table", { name: "Forbidden networks" }),
      ).getByText("999"),
    ).toBeInTheDocument();
    expect(screen.getByText("+15550100")).toBeInTheDocument();
    expect(screen.getByText("Disabled")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Edit SMS" }));
    let dialog = screen.getByRole("dialog", { name: "Edit SMS" });
    fireEvent.change(within(dialog).getByLabelText(/^SMSC address/), {
      target: { value: "" },
    });
    expect(
      within(dialog).getByRole("button", { name: "Update" }),
    ).toBeDisabled();
    fireEvent.change(within(dialog).getByLabelText(/^SMSC address/), {
      target: { value: "15550199" },
    });
    fireEvent.click(within(dialog).getByRole("button", { name: "Update" }));
    await waitFor(() =>
      expect(screen.queryByRole("dialog")).not.toBeInTheDocument(),
    );
    expect(calls[0]).toEqual({
      method: "PUT",
      path: "/api/v1/profile-types/default",
      body: { ...defaultBody, smsc_address: "15550199" },
    });

    fireEvent.click(
      screen.getByRole("button", { name: "Edit forbidden networks" }),
    );
    dialog = screen.getByRole("dialog", {
      name: "Edit Forbidden Networks (FPLMN)",
    });
    fireEvent.click(
      within(dialog).getByRole("button", { name: "Remove 999-99" }),
    );
    fireEvent.change(within(dialog).getByLabelText("MCC"), {
      target: { value: "001" },
    });
    fireEvent.change(within(dialog).getByLabelText("MNC"), {
      target: { value: "01" },
    });
    const addFPLMN = within(dialog).getByRole("button", { name: "Add" });
    expect(addFPLMN).toBeDisabled();
    expect(addFPLMN.parentElement).toHaveAttribute(
      "aria-label",
      "Home networks include this network.",
    );
    fireEvent.click(within(dialog).getByRole("button", { name: "Update" }));
    await waitFor(() =>
      expect(screen.queryByRole("dialog")).not.toBeInTheDocument(),
    );
    expect(calls[1]).toEqual({
      method: "PUT",
      path: "/api/v1/profile-types/default",
      body: { ...defaultBody, fplmn: [] },
    });

    fireEvent.click(screen.getByRole("button", { name: "Edit home networks" }));
    dialog = screen.getByRole("dialog", {
      name: "Edit Home Networks (HPLMNwAcT)",
    });
    const add = within(dialog).getByRole("button", { name: "Add" });
    expect(add).toBeDisabled();
    fireEvent.change(within(dialog).getByLabelText("MCC"), {
      target: { value: "002" },
    });
    fireEvent.change(within(dialog).getByLabelText("MNC"), {
      target: { value: "02" },
    });
    fireEvent.click(within(dialog).getByRole("button", { name: "5G" }));
    expect(add).toBeEnabled();
    fireEvent.click(add);
    fireEvent.click(
      within(dialog).getByRole("button", { name: "Move 002-02 up" }),
    );
    expect(
      within(dialog).getByRole("button", { name: "Move 002-02 up" }),
    ).toBeDisabled();
    fireEvent.click(within(dialog).getByRole("button", { name: "Update" }));
    await waitFor(() =>
      expect(screen.queryByRole("dialog")).not.toBeInTheDocument(),
    );
    expect(calls[2]).toEqual({
      method: "PUT",
      path: "/api/v1/profile-types/default",
      body: {
        ...defaultBody,
        hplmnwact: [
          { mcc: "002", mnc: "02", access_technologies: ["eutran"] },
          ...defaultBody.hplmnwact,
        ],
      },
    });

    fireEvent.click(screen.getByRole("button", { name: "Edit USIM services" }));
    dialog = screen.getByRole("dialog", { name: "Edit USIM Services" });
    fireEvent.mouseDown(
      within(dialog).getByRole("combobox", { name: "Service" }),
    );
    expect(screen.queryByRole("option", { name: /^124 / })).toBeNull();
    expect(screen.queryByRole("option", { name: /^99 / })).toBeNull();
    fireEvent.click(
      screen.getByRole("option", { name: "30 — Call Control by USIM" }),
    );
    fireEvent.click(within(dialog).getByRole("button", { name: "Add" }));
    fireEvent.click(
      within(dialog).getByRole("button", { name: "Remove service 2" }),
    );
    fireEvent.click(within(dialog).getByRole("button", { name: "Update" }));
    await waitFor(() =>
      expect(screen.queryByRole("dialog")).not.toBeInTheDocument(),
    );
    expect(calls[3]).toEqual({
      method: "PUT",
      path: "/api/v1/profile-types/default",
      body: { ...defaultBody, usim_services: [30] },
    });

    fireEvent.click(screen.getByRole("button", { name: "Edit ISIM services" }));
    dialog = screen.getByRole("dialog", { name: "Edit ISIM Services" });
    fireEvent.mouseDown(
      within(dialog).getByRole("combobox", { name: "Service" }),
    );
    fireEvent.click(
      screen.getByRole("option", {
        name: "9 — Communication Control for IMS by ISIM",
      }),
    );
    fireEvent.click(within(dialog).getByRole("button", { name: "Add" }));
    fireEvent.click(within(dialog).getByRole("button", { name: "Update" }));
    await waitFor(() =>
      expect(screen.queryByRole("dialog")).not.toBeInTheDocument(),
    );
    expect(calls[4]).toEqual({
      method: "PUT",
      path: "/api/v1/profile-types/default",
      body: { ...defaultBody, isim_services: [9] },
    });

    fireEvent.click(screen.getByRole("button", { name: "Edit PIN policy" }));
    dialog = screen.getByRole("dialog", { name: "Edit PIN Policy" });
    fireEvent.click(within(dialog).getByLabelText("PIN1 enabled"));
    fireEvent.change(within(dialog).getByLabelText(/^PIN attempts/), {
      target: { value: "5" },
    });
    fireEvent.click(within(dialog).getByRole("button", { name: "Update" }));
    await waitFor(() =>
      expect(screen.queryByRole("dialog")).not.toBeInTheDocument(),
    );
    expect(calls[5]).toEqual({
      method: "PUT",
      path: "/api/v1/profile-types/default",
      body: {
        ...defaultBody,
        pin: { pin1_enabled: true, pin_attempts: 5, puk_attempts: 10 },
      },
    });

    fireEvent.click(screen.getByRole("button", { name: "Edit applications" }));
    dialog = screen.getByRole("dialog", { name: "Edit Applications" });
    fireEvent.mouseDown(
      within(dialog).getByRole("combobox", { name: "SUCI protection scheme" }),
    );
    fireEvent.click(screen.getByRole("option", { name: "Null scheme" }));
    fireEvent.click(within(dialog).getByRole("button", { name: "Update" }));
    await waitFor(() =>
      expect(screen.queryByRole("dialog")).not.toBeInTheDocument(),
    );
    expect(calls[6]).toEqual({
      method: "PUT",
      path: "/api/v1/profile-types/default",
      body: { ...defaultBody, suci_protection_scheme: "null" },
    });

    expect(row("Downloads")).toHaveTextContent("Allowed");
    fireEvent.click(
      screen.getByRole("button", { name: "Edit download policy" }),
    );
    dialog = screen.getByRole("dialog", { name: "Edit Download Policy" });
    fireEvent.click(within(dialog).getByLabelText("Allow Field-Test eUICCs"));
    fireEvent.click(within(dialog).getByRole("button", { name: "Update" }));
    await waitFor(() =>
      expect(screen.queryByRole("dialog")).not.toBeInTheDocument(),
    );
    expect(calls[7]).toEqual({
      method: "PUT",
      path: "/api/v1/profile-types/default",
      body: { ...defaultBody, allow_field_test_euiccs: false },
    });
  });

  it("edits the device display, profile policy and notifications", async () => {
    const calls = serve();
    renderAt("/profile-types/default");

    const table = await screen.findByRole("table", { name: "Notifications" });
    expect(within(table).getByText("smdp.example.com")).toBeInTheDocument();
    expect(within(table).getByText("Disable")).toBeInTheDocument();

    fireEvent.click(
      screen.getByRole("button", { name: "Edit device display" }),
    );
    let dialog = screen.getByRole("dialog", { name: "Edit Device Display" });
    fireEvent.change(within(dialog).getByLabelText(/^Profile name/), {
      target: { value: "" },
    });
    expect(
      within(dialog).getByRole("button", { name: "Update" }),
    ).toBeDisabled();
    fireEvent.change(within(dialog).getByLabelText(/^Profile name/), {
      target: { value: "Ella Private 5G" },
    });
    fireEvent.change(within(dialog).getByLabelText("Service provider name"), {
      target: { value: "SP Name \u30eb" },
    });
    expect(
      within(dialog).getByRole("button", { name: "Remove" }),
    ).toBeDisabled();
    expect(within(dialog).getByLabelText("No icon")).toBeInTheDocument();
    fireEvent.change(within(dialog).getByLabelText("Icon file"), {
      target: {
        files: [new File([new Uint8Array([0x47, 0x49, 0x46])], "a.gif")],
      },
    });
    expect(
      await within(dialog).findByText("Choose a PNG or JPEG image."),
    ).toBeInTheDocument();
    fireEvent.change(within(dialog).getByLabelText("Icon file"), {
      target: {
        files: [new File([new Uint8Array([0xff, 0xd8, 0xff, 0xe0])], "a.jpg")],
      },
    });
    expect(await within(dialog).findByAltText("Icon")).toBeInTheDocument();
    expect(within(dialog).queryByLabelText("No icon")).not.toBeInTheDocument();
    fireEvent.click(within(dialog).getByRole("button", { name: "Update" }));
    await waitFor(() =>
      expect(screen.queryByRole("dialog")).not.toBeInTheDocument(),
    );
    expect(calls[0]).toEqual({
      method: "PUT",
      path: "/api/v1/profile-types/default",
      body: {
        ...defaultBody,
        metadata: {
          ...defaultBody.metadata,
          service_provider_name: "SP Name \u30eb",
          profile_name: "Ella Private 5G",
          icon: "/9j/4A==",
        },
      },
    });

    fireEvent.click(
      screen.getByRole("button", { name: "Edit profile policy" }),
    );
    dialog = screen.getByRole("dialog", { name: "Edit Profile Policy" });
    expect(
      within(dialog).getByLabelText("Forbid deletion (PPR2)"),
    ).toBeDisabled();
    fireEvent.click(within(dialog).getByLabelText("Include the profile owner"));
    fireEvent.click(within(dialog).getByLabelText("Forbid deletion (PPR2)"));
    fireEvent.click(within(dialog).getByRole("button", { name: "Update" }));
    await waitFor(() =>
      expect(screen.queryByRole("dialog")).not.toBeInTheDocument(),
    );
    expect(calls[1]).toEqual({
      method: "PUT",
      path: "/api/v1/profile-types/default",
      body: {
        ...defaultBody,
        metadata: {
          ...defaultBody.metadata,
          profile_owner: true,
          profile_policy_rules: ["ppr2"],
        },
      },
    });

    fireEvent.click(screen.getByRole("button", { name: "Edit notifications" }));
    dialog = screen.getByRole("dialog", { name: "Edit Notifications" });
    const add = within(dialog).getByRole("button", { name: "Add" });
    fireEvent.change(within(dialog).getByLabelText("Address"), {
      target: { value: "smdp.example.com:443" },
    });
    expect(add.parentElement).toHaveAttribute(
      "aria-label",
      "A domain name with an optional port.",
    );
    fireEvent.change(within(dialog).getByLabelText("Address"), {
      target: { value: "other.example.com:8443" },
    });
    expect(add.parentElement).toHaveAttribute("aria-label", "Select an event.");
    fireEvent.click(within(dialog).getByLabelText("Install"));
    expect(add).toBeEnabled();
    fireEvent.click(add);
    fireEvent.click(
      within(dialog).getByRole("button", { name: "Remove smdp.example.com" }),
    );
    fireEvent.click(within(dialog).getByRole("button", { name: "Update" }));
    await waitFor(() =>
      expect(screen.queryByRole("dialog")).not.toBeInTheDocument(),
    );
    expect(calls[2]).toEqual({
      method: "PUT",
      path: "/api/v1/profile-types/default",
      body: {
        ...defaultBody,
        metadata: {
          ...defaultBody.metadata,
          notifications: [
            { address: "other.example.com:8443", events: ["install"] },
          ],
        },
      },
    });
  });

  it("refuses to drop the ISIM while the profile type has ISIM services", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(
        stubApi({
          "/api/v1/profile-types/default": () =>
            json(200, { result: { ...defaultType, isim_services: [9] } }),
        }),
      ),
    );
    renderAt("/profile-types/default");

    fireEvent.click(
      await screen.findByRole("button", { name: "Edit applications" }),
    );
    const dialog = screen.getByRole("dialog", { name: "Edit Applications" });
    const update = within(dialog).getByRole("button", { name: "Update" });
    expect(update).toBeEnabled();
    fireEvent.click(within(dialog).getByLabelText("ISIM application"));
    expect(update).toBeDisabled();
    expect(
      within(dialog).getByText("ISIM services need an ISIM."),
    ).toBeInTheDocument();
  });

  it("deletes an unused profile type", async () => {
    const calls = serve();
    renderAt("/profile-types/default");

    expect(await screen.findByText("ECIES Profile A")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Delete" }));
    const confirm = screen.getByRole("dialog", { name: "Delete Profile Type" });
    fireEvent.click(within(confirm).getByRole("button", { name: "Delete" }));

    await waitFor(() =>
      expect(calls[0]).toEqual({
        method: "DELETE",
        path: "/api/v1/profile-types/default",
      }),
    );
  });

  it("disables Delete of a profile type in use, with the reason", async () => {
    serve();
    renderAt("/profile-types/lte-only");

    expect(await screen.findByText("USIM")).toBeInTheDocument();
    const del = screen.getByRole("button", { name: "Delete" });
    expect(del).toBeDisabled();
    expect(screen.getByLabelText("Used by 2 profiles.")).toContainElement(del);
  });

  it("disables the changes for a read-only user, with the reason", async () => {
    serve();
    renderAt("/profile-types/default", readOnlyAuth);

    expect(await screen.findByText("ECIES Profile A")).toBeInTheDocument();
    for (const name of [...EDIT_BUTTONS, "Delete"]) {
      const button = screen.getByRole("button", { name });
      expect(button).toBeDisabled();
      expect(button.parentElement).toHaveAttribute(
        "aria-label",
        "Your role cannot change profile types.",
      );
    }
  });

  it("disables Create for a read-only user, with the reason", async () => {
    serve();
    renderAt("/profile-types", readOnlyAuth);

    expect(
      await screen.findByRole("link", { name: "default" }),
    ).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Create" })).toBeDisabled();
    expect(
      screen.getByLabelText("Your role cannot change profile types."),
    ).toContainElement(screen.getByRole("button", { name: "Create" }));
  });
});
