import { afterEach, describe, expect, it, vi } from "vitest";
import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import EsimProfileDetail from "@/pages/EsimProfileDetail";
import EsimProfiles from "@/pages/EsimProfiles";
import type {
  ActivationCode,
  ES2PlusNotification,
  Order,
  Profile,
} from "@/queries/profiles";
import { page } from "@/test/fixtures";
import type { Auth } from "@/contexts/AuthContext";
import {
  adminAuth,
  json,
  networkManagerAuth,
  readOnlyAuth,
  renderWithClient,
  stubApi,
} from "@/test/render";

const ICCID = "89000123456789012341";

const profile: Profile = {
  iccid: ICCID,
  imsi: "001010123456789",
  mnc_length: 2,
  profile_type: "default",
  msisdn: "15550123",
  state: "available",
  created_at: "2026-12-01T12:00:00.000Z",
  updated_at: "2026-12-01T12:00:00.000Z",
};

const activation: ActivationCode = {
  matching_id: "ABCDE-12345-FGHIJ-67890",
  activation_code: "LPA:1$smdp.example.com$ABCDE-12345-FGHIJ-67890",
};

const codes = {
  pin1: "0000",
  puk1: "12345678",
  pin2: "4321",
  puk2: "87654321",
  adm1: "11223344",
};

const order: Order = {
  iccid: ICCID,
  confirmation_code_required: false,
  state: "released",
  download_attempts: 0,
  created_at: "2026-12-01T12:00:00.000Z",
  smds_event_registered: false,
};

const lists: string[] = [];

const serve = (
  withOrder = false,
  state: Profile["state"] = withOrder ? "released" : "available",
  extra: {
    order?: Partial<Order>;
    notifications?: ES2PlusNotification[];
  } = {},
) => {
  const calls: { method: string; path: string; body?: unknown }[] = [];
  lists.length = 0;
  let current: Order | null = withOrder
    ? { ...order, state, ...extra.order }
    : null;
  const record = (url: URL, init?: RequestInit) =>
    calls.push({
      method: String(init?.method),
      path: url.pathname + url.search,
      ...(init?.body ? { body: JSON.parse(String(init.body)) } : {}),
    });
  vi.stubGlobal(
    "fetch",
    vi.fn(
      stubApi({
        "/api/v1/profile-types": () =>
          json(200, {
            result: page([
              { name: "default", isim: false },
              { name: "volte", isim: true },
            ]),
          }),
        "/api/v1/profiles": (url, init) => {
          if (init?.method === "POST") {
            record(url, init);
            return json(201, { result: { message: "created" } });
          }
          lists.push(url.pathname + url.search);
          return json(200, { result: page([profile]) });
        },
        [`/api/v1/profiles/${ICCID}`]: (url, init) => {
          if (init?.method === "DELETE") {
            record(url, init);
            return json(200, { result: { message: "ok" } });
          }
          return json(200, {
            result: {
              ...profile,
              state: current ? state : "available",
            },
          });
        },
        [`/api/v1/profiles/${ICCID}/order`]: (url, init) => {
          if (init?.method === "POST") {
            record(url, init);
            current = order;
            return json(201, { result: { ...order, ...activation } });
          }
          if (init?.method === "DELETE") {
            record(url, init);
            current = null;
            return json(200, { result: { message: "ok" } });
          }
          return current
            ? json(200, { result: current })
            : json(404, { error: "Download order not found" });
        },
        [`/api/v1/profiles/${ICCID}/order/activation-code`]: (url, init) => {
          record(url, init);
          return current
            ? json(200, { result: activation })
            : json(404, { error: "Download order not found" });
        },
        [`/api/v1/profiles/${ICCID}/es2plus-notifications`]: (url) => {
          const items = extra.notifications ?? [];
          const pageNumber = Number(url.searchParams.get("page"));
          const perPage = Number(url.searchParams.get("per_page"));
          return json(200, {
            result: {
              items: items.slice(
                (pageNumber - 1) * perPage,
                pageNumber * perPage,
              ),
              page: pageNumber,
              per_page: perPage,
              total_count: items.length,
            },
          });
        },
        [`/api/v1/profiles/${ICCID}/codes`]: (url, init) => {
          record(url, init);
          return json(200, { result: codes });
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
        <Route path="/profiles" element={<EsimProfiles />} />
        <Route path="/profiles/:iccid" element={<EsimProfileDetail />} />
      </Routes>
    </MemoryRouter>,
    auth,
  );

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("EsimProfiles", () => {
  it("lists the profiles, each a link to its page", async () => {
    serve();
    renderAt("/profiles");

    expect(
      await screen.findByRole("heading", { level: 1, name: "Profiles (1)" }),
    ).toBeInTheDocument();
    expect(await screen.findByRole("link", { name: ICCID })).toHaveAttribute(
      "href",
      `/profiles/${ICCID}`,
    );
    expect(screen.getByText("Available")).toBeInTheDocument();
  });

  it("creates a profile", async () => {
    const calls = serve();
    renderAt("/profiles");

    fireEvent.click(await screen.findByRole("button", { name: "Create" }));
    const dialog = screen.getByRole("dialog", { name: "Create Profile" });
    const create = within(dialog).getByRole("button", { name: "Create" });
    expect(create).toBeDisabled();

    fireEvent.change(within(dialog).getByRole("textbox", { name: /^ICCID/ }), {
      target: { value: "89000123456789012342" },
    });
    expect(
      within(dialog).getByText("The check digit is wrong."),
    ).toBeInTheDocument();
    fireEvent.change(within(dialog).getByRole("textbox", { name: /^ICCID/ }), {
      target: { value: ICCID },
    });
    fireEvent.change(within(dialog).getByRole("textbox", { name: /^IMSI/ }), {
      target: { value: "001010123456789" },
    });
    fireEvent.mouseDown(
      within(dialog).getByRole("combobox", { name: /^Profile type/ }),
    );
    fireEvent.click(await screen.findByRole("option", { name: "default" }));
    fireEvent.change(within(dialog).getByRole("textbox", { name: /^Ki/ }), {
      target: { value: "000102030405060708090a0b0c0d0e0f" },
    });
    expect(create).toBeDisabled();
    fireEvent.change(within(dialog).getByRole("textbox", { name: /^OPc/ }), {
      target: { value: "0102030405060708090a0b0c0d0e0f00" },
    });
    expect(create).toBeEnabled();
    fireEvent.mouseDown(
      within(dialog).getByRole("combobox", { name: /^Profile type/ }),
    );
    fireEvent.click(await screen.findByRole("option", { name: "volte" }));
    expect(create).toBeDisabled();
    fireEvent.change(within(dialog).getByLabelText(/^MSISDN/), {
      target: { value: "15550123" },
    });
    expect(create).toBeEnabled();
    fireEvent.mouseDown(
      within(dialog).getByRole("combobox", { name: /^Profile type/ }),
    );
    fireEvent.click(await screen.findByRole("option", { name: "default" }));

    fireEvent.click(create);

    await waitFor(() =>
      expect(screen.queryByRole("dialog")).not.toBeInTheDocument(),
    );
    expect(calls).toEqual([
      {
        method: "POST",
        path: "/api/v1/profiles",
        body: {
          iccid: ICCID,
          imsi: "001010123456789",
          mnc_length: 2,
          profile_type: "default",
          ki: "000102030405060708090a0b0c0d0e0f",
          opc: "0102030405060708090a0b0c0d0e0f00",
          msisdn: "15550123",
        },
      },
    ]);
  });

  it("creates a download order and shows its activation code", async () => {
    const calls = serve();
    renderAt(`/profiles/${ICCID}`);

    expect(
      await screen.findByRole("heading", {
        level: 1,
        name: `Profiles / ${ICCID}`,
      }),
    ).toBeInTheDocument();
    await waitFor(() =>
      expect(
        screen.getByRole("button", { name: "Reveal activation code" })
          .parentElement,
      ).toHaveAttribute("aria-label", "The profile has no download order."),
    );
    expect(screen.getByLabelText("QR code not revealed")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Create" }));
    const dialog = screen.getByRole("dialog", {
      name: "Create Download Order",
    });
    fireEvent.change(within(dialog).getByLabelText("EID"), {
      target: { value: "123" },
    });
    expect(
      within(dialog).getByRole("button", { name: "Create" }),
    ).toBeDisabled();
    fireEvent.change(within(dialog).getByLabelText("EID"), {
      target: { value: "89049032123451234512345678901235" },
    });
    fireEvent.change(within(dialog).getByLabelText(/^Confirmation code/), {
      target: { value: "1234" },
    });
    fireEvent.change(within(dialog).getByLabelText("Expiry date"), {
      target: { value: "2000-01-01" },
    });
    expect(
      within(dialog).getByRole("button", { name: "Create" }),
    ).toBeDisabled();
    fireEvent.change(within(dialog).getByLabelText("Expiry date"), {
      target: { value: "2999-01-31" },
    });
    fireEvent.click(within(dialog).getByRole("button", { name: "Create" }));

    expect(
      await screen.findByText(activation.activation_code),
    ).toBeInTheDocument();
    expect(
      screen.getByRole("img", {
        name: `QR code of the activation code ${activation.activation_code}`,
      }),
    ).toHaveAttribute("src", expect.stringMatching(/^data:image\/gif;base64,/));
    expect(calls.find((c) => c.method === "POST")).toEqual({
      method: "POST",
      path: `/api/v1/profiles/${ICCID}/order`,
      body: {
        eid: "89049032123451234512345678901235",
        confirmation_code: "1234",
        expires_at: new Date(2999, 1, 1).toISOString(),
      },
    });
  });

  it("cancels the download order and deletes the profile", async () => {
    const calls = serve(true);
    renderAt(`/profiles/${ICCID}`);

    expect(
      await screen.findByRole("button", { name: "Reveal activation code" }),
    ).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    const confirm = screen.getByRole("dialog", {
      name: "Cancel Download Order",
    });
    fireEvent.mouseDown(
      within(confirm).getByRole("combobox", {
        name: "Profile state after cancellation",
      }),
    );
    fireEvent.click(screen.getByRole("option", { name: "Unavailable" }));
    fireEvent.click(
      within(confirm).getByRole("button", { name: "Cancel Order" }),
    );

    await waitFor(() =>
      expect(
        screen.getByRole("button", { name: "Reveal activation code" })
          .parentElement,
      ).toHaveAttribute("aria-label", "The profile has no download order."),
    );
    expect(screen.getByLabelText("QR code not revealed")).toBeInTheDocument();
    const deletes = () => calls.filter((c) => c.method === "DELETE");
    expect(deletes()[0]).toEqual({
      method: "DELETE",
      path: `/api/v1/profiles/${ICCID}/order?final_state=unavailable`,
    });

    fireEvent.click(screen.getByRole("button", { name: "Delete" }));
    const del = screen.getByRole("dialog", { name: "Delete Profile" });
    fireEvent.click(within(del).getByRole("button", { name: "Delete" }));

    await waitFor(() =>
      expect(deletes()[1]).toEqual({
        method: "DELETE",
        path: `/api/v1/profiles/${ICCID}`,
      }),
    );
  });

  it("disables the changes for a read-only user, with the reason", async () => {
    const calls = serve(true);
    renderAt(`/profiles/${ICCID}`, readOnlyAuth);

    expect(await screen.findByText("Released")).toBeInTheDocument();
    for (const name of ["Create", "Cancel", "Delete"]) {
      const button = screen.getByRole("button", { name });
      expect(button).toBeDisabled();
      expect(button.parentElement).toHaveAttribute(
        "aria-label",
        "Your role cannot change profiles.",
      );
    }
    for (const label of ["Matching ID", "Activation code"]) {
      expect(screen.getByText(label).nextElementSibling).toHaveTextContent(
        /^—$/,
      );
    }
    const copy = screen.getByRole("button", { name: "Copy activation code" });
    expect(copy).toBeDisabled();
    expect(copy.parentElement).toHaveAttribute(
      "aria-label",
      "Your role cannot see activation codes.",
    );
    expect(
      screen.getByRole("button", { name: "Reveal activation code" })
        .parentElement,
    ).toHaveAttribute("aria-label", "Your role cannot see activation codes.");
    const reveal = screen.getByRole("button", { name: "Reveal codes" });
    expect(reveal).toBeDisabled();
    expect(reveal.parentElement).toHaveAttribute(
      "aria-label",
      "Your role cannot see profile codes.",
    );
    expect(calls).toEqual([]);
  });

  it("reveals the profile codes to an admin only", async () => {
    const calls = serve();
    renderAt(`/profiles/${ICCID}`);

    expect(
      await screen.findByRole("heading", { level: 2, name: "Codes" }),
    ).toBeInTheDocument();
    for (const label of ["PIN1", "PUK1", "PIN2", "PUK2", "ADM1"]) {
      expect(screen.getByText(label).nextElementSibling).toHaveTextContent(
        /^—$/,
      );
    }
    expect(calls).toEqual([]);

    fireEvent.click(screen.getByRole("button", { name: "Reveal codes" }));
    const dialog = screen.getByRole("dialog", { name: "Reveal Codes" });
    fireEvent.change(within(dialog).getByLabelText(/^Reason/), {
      target: { value: "Ticket 42" },
    });
    fireEvent.click(within(dialog).getByRole("button", { name: "Reveal" }));
    expect(await screen.findByText("87654321")).toBeInTheDocument();
    expect(screen.getByText("ADM1").nextElementSibling).toHaveTextContent(
      "11223344",
    );
    expect(calls).toEqual([
      {
        method: "GET",
        path: `/api/v1/profiles/${ICCID}/codes?reason=Ticket+42`,
      },
    ]);

    fireEvent.click(screen.getByRole("button", { name: "Hide codes" }));
    expect(screen.queryByText("87654321")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Reveal codes" }));
    expect(
      screen.getByRole("dialog", { name: "Reveal Codes" }),
    ).toBeInTheDocument();
  });

  it("shows the activation code to a network manager, with a reason, but not the profile codes", async () => {
    const calls = serve(true);
    renderAt(`/profiles/${ICCID}`, networkManagerAuth);

    fireEvent.click(
      await screen.findByRole("button", { name: "Reveal activation code" }),
    );
    expect(calls).toEqual([]);
    const dialog = screen.getByRole("dialog", {
      name: "Reveal Activation Code",
    });
    fireEvent.change(within(dialog).getByLabelText(/^Reason/), {
      target: { value: "Print the QR code" },
    });
    fireEvent.click(within(dialog).getByRole("button", { name: "Reveal" }));
    expect(
      await screen.findByText(activation.activation_code),
    ).toBeInTheDocument();
    expect(calls).toEqual([
      {
        method: "GET",
        path: `/api/v1/profiles/${ICCID}/order/activation-code?reason=Print+the+QR+code`,
      },
    ]);

    fireEvent.click(
      screen.getByRole("button", { name: "Hide activation code" }),
    );
    expect(screen.queryByText(activation.activation_code)).toBeNull();
    expect(screen.getByLabelText("QR code not revealed")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Reveal codes" })).toBeDisabled();
    fireEvent.click(
      screen.getByRole("button", { name: "Reveal activation code" }),
    );
    expect(
      screen.getByRole("dialog", { name: "Reveal Activation Code" }),
    ).toBeInTheDocument();
  });

  it("disables Create for a read-only user, with the reason", async () => {
    serve();
    renderAt("/profiles", readOnlyAuth);

    expect(
      await screen.findByRole("link", { name: ICCID }),
    ).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Create" })).toBeDisabled();
    expect(
      screen.getByLabelText("Your role cannot change profiles."),
    ).toContainElement(screen.getByRole("button", { name: "Create" }));
  });

  it("shows every row of the download order card without an order", async () => {
    serve();
    renderAt(`/profiles/${ICCID}`);

    await waitFor(() =>
      expect(
        screen.getByRole("button", { name: "Reveal activation code" })
          .parentElement,
      ).toHaveAttribute("aria-label", "The profile has no download order."),
    );
    expect(screen.getByLabelText("QR code not revealed")).toBeInTheDocument();
    const card = screen.getByRole("region", { name: "Download Order" });
    for (const label of [
      "Matching ID",
      "Activation code",
      "EID",
      "ES2+ client",
      "SM-DS",
      "Confirmation code",
      "Download attempts",
      "Created",
      "Expires",
    ]) {
      expect(
        within(card).getByText(label).nextElementSibling,
      ).toHaveTextContent("—");
    }
    expect(
      screen.getByRole("button", { name: "Copy activation code" }),
    ).toBeDisabled();
    expect(screen.getByRole("button", { name: "Create" })).toBeEnabled();
    const cancel = screen.getByRole("button", { name: "Cancel" });
    expect(cancel).toBeDisabled();
    expect(cancel.parentElement).toHaveAttribute(
      "aria-label",
      "The profile has no download order.",
    );
    expect(screen.getByRole("button", { name: "Delete" })).toBeEnabled();
  });

  it("disables Cancel and Delete in the states the server refuses", async () => {
    serve(true, "downloaded");
    renderAt(`/profiles/${ICCID}`);

    expect(
      await screen.findByRole("button", { name: "Reveal activation code" }),
    ).toBeInTheDocument();
    expect(screen.getByText("Downloaded")).toHaveClass("MuiChip-label");
    const cancel = screen.getByRole("button", { name: "Cancel" });
    expect(cancel).toBeDisabled();
    expect(cancel.parentElement).toHaveAttribute(
      "aria-label",
      "The download order can no longer be cancelled: the profile is downloaded.",
    );
    const del = screen.getByRole("button", { name: "Delete" });
    expect(del).toBeDisabled();
    expect(del.parentElement).toHaveAttribute(
      "aria-label",
      "The profile is being downloaded.",
    );
    const create = screen.getByRole("button", { name: "Create" });
    expect(create).toBeDisabled();
    expect(create.parentElement).toHaveAttribute(
      "aria-label",
      "The profile already has a download order.",
    );
  });

  it("disables Delete while the download order is pending", async () => {
    serve(true);
    renderAt(`/profiles/${ICCID}`);

    expect(
      await screen.findByRole("button", { name: "Reveal activation code" }),
    ).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Cancel" })).toBeEnabled();
    const del = screen.getByRole("button", { name: "Delete" });
    expect(del).toBeDisabled();
    expect(del.parentElement).toHaveAttribute(
      "aria-label",
      "The profile has a pending download order.",
    );
  });

  it("shows the ES2+ client and the SM-DS of an ES2+ download order", async () => {
    serve(true, "allocated", {
      order: {
        es2plus_client: "operator-bss",
        smds_address: "smds.example.com",
        smds_event_registered: true,
      },
    });
    renderAt(`/profiles/${ICCID}`);

    const reveal = await screen.findByRole("button", {
      name: "Reveal activation code",
    });
    expect(
      screen.getByText("ES2+ client").nextElementSibling,
    ).toHaveTextContent(/^operator-bss$/);
    expect(screen.getByText("SM-DS").nextElementSibling).toHaveTextContent(
      /^smds\.example\.com, registered$/,
    );
    expect(reveal).toBeDisabled();
    expect(reveal.parentElement).toHaveAttribute(
      "aria-label",
      "The download order has no matching ID.",
    );
    expect(screen.getByRole("button", { name: "Cancel" })).toBeEnabled();
  });

  it("shows an SM-DS address not registered yet", async () => {
    serve(true, "released", {
      order: { smds_address: "smds.example.com" },
    });
    renderAt(`/profiles/${ICCID}`);

    expect(
      await screen.findByRole("button", { name: "Reveal activation code" }),
    ).toBeEnabled();
    expect(screen.getByText("SM-DS").nextElementSibling).toHaveTextContent(
      /^smds\.example\.com, not registered$/,
    );
    expect(
      screen.getByText("ES2+ client").nextElementSibling,
    ).toHaveTextContent(/^—$/);
  });

  it("disables the activation code of a linked order, with the reason", async () => {
    serve(true, "linked", { order: { es2plus_client: "operator-bss" } });
    renderAt(`/profiles/${ICCID}`, networkManagerAuth);

    const reveal = await screen.findByRole("button", {
      name: "Reveal activation code",
    });
    expect(reveal).toBeDisabled();
    expect(reveal.parentElement).toHaveAttribute(
      "aria-label",
      "The download order has no matching ID.",
    );
  });

  it("shows the error when the download order has no matching ID", async () => {
    serve(true, "confirmed", { order: { es2plus_client: "operator-bss" } });
    vi.stubGlobal(
      "fetch",
      vi.fn(
        stubApi({
          [`/api/v1/profiles/${ICCID}`]: () =>
            json(200, { result: { ...profile, state: "confirmed" } }),
          [`/api/v1/profiles/${ICCID}/order`]: () =>
            json(200, { result: { ...order, state: "confirmed" } }),
          [`/api/v1/profiles/${ICCID}/order/activation-code`]: () =>
            json(409, { error: "The download order has no matching ID" }),
          [`/api/v1/profiles/${ICCID}/es2plus-notifications`]: () =>
            json(200, {
              result: { items: [], page: 1, per_page: 10, total_count: 0 },
            }),
        }),
      ),
    );
    renderAt(`/profiles/${ICCID}`);

    fireEvent.click(
      await screen.findByRole("button", { name: "Reveal activation code" }),
    );
    const dialog = screen.getByRole("dialog", {
      name: "Reveal Activation Code",
    });
    fireEvent.change(within(dialog).getByLabelText(/^Reason/), {
      target: { value: "Print the QR code" },
    });
    fireEvent.click(within(dialog).getByRole("button", { name: "Reveal" }));
    expect(
      await within(dialog).findByText(/The download order has no matching ID/),
    ).toBeInTheDocument();
  });

  it("disables Delete while an ES2+ download order is in progress", async () => {
    for (const state of ["allocated", "linked", "confirmed"] as const) {
      serve(true, state);
      const { unmount } = renderAt(`/profiles/${ICCID}`);

      await waitFor(() =>
        expect(
          screen.getByRole("button", { name: "Delete" }).parentElement,
        ).toHaveAttribute(
          "aria-label",
          "The profile has a pending download order.",
        ),
      );
      expect(screen.getByRole("button", { name: "Delete" })).toBeDisabled();
      unmount();
      vi.unstubAllGlobals();
    }
  });

  it("lists the ES2+ notifications of the profile, with labels", async () => {
    serve(true, "installed", {
      order: { es2plus_client: "operator-bss" },
      notifications: [
        {
          notification_point_id: 4,
          status: "Failed",
          state: "pending",
          attempts: 2,
          created_at: "2026-12-01T12:01:00.000Z",
        },
        {
          notification_point_id: 3,
          status: "Executed-Success",
          state: "delivered",
          attempts: 1,
          created_at: "2026-12-01T12:00:00.000Z",
          delivered_at: "2026-12-01T12:00:05.000Z",
        },
      ],
    });
    renderAt(`/profiles/${ICCID}`);

    const grid = await screen.findByRole("grid", {
      name: "ES2+ notifications",
    });
    await waitFor(() =>
      expect(within(grid).getAllByRole("row")).toHaveLength(3),
    );
    expect(
      within(grid)
        .getAllByRole("columnheader")
        .map((h) => h.textContent),
    ).toEqual([
      "Point",
      "Status",
      "Delivery state",
      "Attempts",
      "Created",
      "Delivered",
    ]);
    const [, pending, delivered] = within(grid).getAllByRole("row");
    const cells = (row: HTMLElement) =>
      within(row)
        .getAllByRole("gridcell")
        .map((c) => c.textContent);
    expect(cells(pending).slice(0, 4)).toEqual([
      "Installation",
      "Failed",
      "Pending",
      "2",
    ]);
    expect(cells(pending)[5]).toBe("—");
    expect(cells(delivered).slice(0, 4)).toEqual([
      "Download",
      "Success",
      "Delivered",
      "1",
    ]);
  });

  it("pages through the ES2+ notifications", async () => {
    const notifications = Array.from({ length: 12 }, (_, i) => ({
      notification_point_id: (i % 4) + 1,
      status: "Executed-Success",
      state: "delivered" as const,
      attempts: i + 1,
      created_at: "2026-12-01T12:00:00.000Z",
    }));
    serve(true, "installed", { notifications });
    renderAt(`/profiles/${ICCID}`);

    const grid = await screen.findByRole("grid", {
      name: "ES2+ notifications",
    });
    await waitFor(() =>
      expect(within(grid).getAllByRole("row")).toHaveLength(11),
    );
    const card = screen.getByRole("region", { name: "ES2+ Notifications" });
    expect(within(card).getByText("1–10 of 12")).toBeInTheDocument();
    fireEvent.click(
      within(card).getByRole("button", { name: "Go to next page" }),
    );
    await waitFor(() =>
      expect(within(grid).getAllByRole("row")).toHaveLength(3),
    );
    expect(within(card).getByText("11–12 of 12")).toBeInTheDocument();
  });

  it("shows an empty ES2+ notifications card", async () => {
    serve();
    renderAt(`/profiles/${ICCID}`);

    expect(
      await screen.findByRole("region", { name: "ES2+ Notifications" }),
    ).toBeInTheDocument();
    expect(
      await screen.findByText("No ES2+ notifications."),
    ).toBeInTheDocument();
  });

  it("links the profile type and shows the state as a chip", async () => {
    serve();
    renderAt(`/profiles/${ICCID}`);

    expect(
      await screen.findByRole("link", { name: "default" }),
    ).toHaveAttribute("href", "/profile-types/default");
    expect(screen.getByText("Available")).toHaveClass("MuiChip-label");
    expect(screen.getByText("MSISDN").nextElementSibling).toHaveTextContent(
      "+15550123",
    );
    expect(
      screen.getByText("SUCI key identifier").nextElementSibling,
    ).toHaveTextContent("—");
  });

  it("filters the profiles by the profile type of the URL", async () => {
    serve();
    renderAt("/profiles?profile_type=default");

    expect(
      await screen.findByRole("link", { name: ICCID }),
    ).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "default" })).toHaveAttribute(
      "href",
      "/profile-types/default",
    );
    expect(screen.getByText("Available")).toHaveClass("MuiChip-label");
    expect(
      screen.getByRole("combobox", { name: "Profile type" }),
    ).toHaveTextContent("default");
    expect(lists).toContain(
      "/api/v1/profiles?page=1&per_page=25&profile_type=default",
    );

    fireEvent.mouseDown(screen.getByRole("combobox", { name: "Profile type" }));
    fireEvent.click(await screen.findByRole("option", { name: "All" }));

    await waitFor(() =>
      expect(lists).toContain("/api/v1/profiles?page=1&per_page=25"),
    );
  });

  it("filters the profiles by the state of the URL", async () => {
    serve();
    renderAt("/profiles?state=installed");

    expect(
      await screen.findByRole("combobox", { name: "State" }),
    ).toHaveTextContent("Installed");
    await waitFor(() =>
      expect(lists).toContain(
        "/api/v1/profiles?page=1&per_page=25&state=installed",
      ),
    );

    fireEvent.mouseDown(screen.getByRole("combobox", { name: "State" }));
    fireEvent.click(await screen.findByRole("option", { name: "Error" }));

    await waitFor(() =>
      expect(lists).toContain(
        "/api/v1/profiles?page=1&per_page=25&state=error",
      ),
    );
  });
});
