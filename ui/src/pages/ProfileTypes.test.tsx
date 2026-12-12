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
  five_g: true,
  suci_protection_scheme: "profile_a",
  spn: "Ella",
  smsc_address: "15550100",
  hplmnwact: [
    { mcc: "001", mnc: "01", access_technologies: ["eutran", "ngran"] },
  ],
  oplmnwact: [],
  fplmn: [{ mcc: "999", mnc: "99" }],
  usim_services: [2],
  isim_services: [],
  pin: { pin1_enabled: false, pin_attempts: 3, puk_attempts: 10 },
  created_at: "2026-12-01T12:00:00.000Z",
  updated_at: "2026-12-01T12:00:00.000Z",
};

const lte: ProfileType = {
  ...defaultType,
  name: "lte-only",
  isim: false,
  five_g: false,
  suci_protection_scheme: "none",
};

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

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("ProfileTypes", () => {
  it("lists the profile types, each a link to its page", async () => {
    serve();
    renderAt("/profile-types");

    expect(
      await screen.findByRole("heading", {
        level: 1,
        name: "Profile Types (2)",
      }),
    ).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "lte-only" })).toHaveAttribute(
      "href",
      "/profile-types/lte-only",
    );
    expect(screen.getByText("USIM, ISIM")).toBeInTheDocument();
    expect(screen.getByText("ECIES Profile A")).toBeInTheDocument();
  });

  it("creates a profile type with PLMN lists and services", async () => {
    const calls = serve();
    renderAt("/profile-types");

    fireEvent.click(await screen.findByRole("button", { name: "Create" }));
    const dialog = screen.getByRole("dialog", { name: "Create Profile Type" });
    const create = within(dialog).getByRole("button", { name: "Create" });
    expect(create).toBeDisabled();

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
    fireEvent.change(within(dialog).getByLabelText("SMSC address"), {
      target: { value: "+15550100" },
    });
    expect(
      within(dialog).getByText(
        "An E.164 number of at most 15 digits, without +.",
      ),
    ).toBeInTheDocument();
    expect(create).toBeDisabled();
    fireEvent.change(within(dialog).getByLabelText("SMSC address"), {
      target: { value: "15550100" },
    });

    fireEvent.click(
      within(dialog).getByRole("button", { name: "Add HPLMNwAcT" }),
    );
    fireEvent.change(within(dialog).getByLabelText("HPLMNwAcT 1 MCC"), {
      target: { value: "001" },
    });
    expect(create).toBeDisabled();
    fireEvent.change(within(dialog).getByLabelText("HPLMNwAcT 1 MNC"), {
      target: { value: "01" },
    });
    fireEvent.click(within(dialog).getAllByLabelText("NG-RAN")[0]);

    fireEvent.click(within(dialog).getByRole("button", { name: "Add FPLMN" }));
    fireEvent.change(within(dialog).getByLabelText("FPLMN 1 MCC"), {
      target: { value: "999" },
    });
    fireEvent.change(within(dialog).getByLabelText("FPLMN 1 MNC"), {
      target: { value: "999" },
    });

    fireEvent.change(
      within(dialog).getByLabelText("Additional USIM services"),
      {
        target: { value: "124" },
      },
    );
    expect(
      within(dialog).getByText("Service 124 cannot be listed."),
    ).toBeInTheDocument();
    expect(create).toBeDisabled();
    fireEvent.change(
      within(dialog).getByLabelText("Additional USIM services"),
      {
        target: { value: "2, 89" },
      },
    );

    fireEvent.click(create);

    await waitFor(() =>
      expect(screen.queryByRole("dialog")).not.toBeInTheDocument(),
    );
    expect(calls).toEqual([
      {
        method: "POST",
        path: "/api/v1/profile-types",
        body: {
          name: "private-5g",
          isim: true,
          five_g: true,
          suci_protection_scheme: "profile_b",
          spn: "Ella",
          smsc_address: "15550100",
          hplmnwact: [
            {
              mcc: "001",
              mnc: "01",
              access_technologies: ["eutran", "ngran"],
            },
          ],
          oplmnwact: [],
          fplmn: [{ mcc: "999", mnc: "999" }],
          usim_services: [2, 89],
          isim_services: [],
          pin: { pin1_enabled: false, pin_attempts: 3, puk_attempts: 10 },
        },
      },
    ]);
  });

  it("shows a profile type, edits and deletes it", async () => {
    const calls = serve();
    renderAt("/profile-types/default");

    expect(
      await screen.findByRole("heading", {
        level: 1,
        name: "Profile Types / default",
      }),
    ).toBeInTheDocument();
    expect(
      await screen.findByText("001-01 (E-UTRAN, NG-RAN)"),
    ).toBeInTheDocument();
    expect(screen.getByText("999-99")).toBeInTheDocument();
    expect(screen.getByText("+15550100")).toBeInTheDocument();
    expect(screen.getByText("Disabled")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Edit" }));
    const dialog = screen.getByRole("dialog", { name: "Edit Profile Type" });
    expect(
      within(dialog).getByRole("textbox", { name: /^Name/ }),
    ).toBeDisabled();
    fireEvent.click(within(dialog).getByLabelText("5G (DF 5GS)"));
    fireEvent.click(
      within(dialog).getByRole("button", { name: "Remove FPLMN 1" }),
    );
    fireEvent.change(within(dialog).getByLabelText("SMSC address"), {
      target: { value: "" },
    });
    fireEvent.click(within(dialog).getByRole("button", { name: "Update" }));

    await waitFor(() =>
      expect(screen.queryByRole("dialog")).not.toBeInTheDocument(),
    );
    expect(calls[0]).toEqual({
      method: "PUT",
      path: "/api/v1/profile-types/default",
      body: {
        isim: true,
        five_g: false,
        suci_protection_scheme: "none",
        spn: "Ella",
        smsc_address: "",
        hplmnwact: defaultType.hplmnwact,
        oplmnwact: [],
        fplmn: [],
        usim_services: [2],
        isim_services: [],
        pin: defaultType.pin,
      },
    });

    fireEvent.click(screen.getByRole("button", { name: "Delete" }));
    const confirm = screen.getByRole("dialog", { name: "Delete Profile Type" });
    fireEvent.click(within(confirm).getByRole("button", { name: "Delete" }));

    await waitFor(() =>
      expect(calls[1]).toEqual({
        method: "DELETE",
        path: "/api/v1/profile-types/default",
      }),
    );
  });

  it("hides the changes from a read-only user", async () => {
    serve();
    renderAt("/profile-types/default", readOnlyAuth);

    expect(await screen.findByText("ECIES Profile A")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Edit" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Delete" })).toBeNull();
  });

  it("hides Create from a read-only user", async () => {
    serve();
    renderAt("/profile-types", readOnlyAuth);

    expect(
      await screen.findByRole("link", { name: "default" }),
    ).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Create" })).toBeNull();
  });
});
