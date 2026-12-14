import { afterEach, describe, expect, it, vi } from "vitest";
import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import ES2PlusClients from "@/pages/ES2PlusClients";
import type { ES2PlusClient } from "@/queries/es2plus_clients";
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

const PEM = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n";

const bss: ES2PlusClient = {
  name: "operator-bss",
  function_requester_identifier: "1.3.6.1.4.1.99999.1",
  trust_anchor: PEM,
  notification_url: "https://bss.example.com/es2plus",
  trust_anchor_subject: "CN=Operator CA,O=Operator",
  trust_anchor_expires_at: "2036-12-01T12:00:00.000Z",
  created_at: "2026-12-01T12:00:00.000Z",
  updated_at: "2026-12-01T12:00:00.000Z",
};

const lab: ES2PlusClient = {
  ...bss,
  name: "lab",
  function_requester_identifier: "1.3.6.1.4.1.99999.2",
  notification_url: "",
  trust_anchor_subject: "CN=Lab CA",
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
        "/api/v1/es2plus-clients": (url, init) => {
          if (init?.method === "POST") {
            record(url, init);
            return json(201, { result: { message: "created" } });
          }
          return json(200, { result: page([bss, lab]) });
        },
        "/api/v1/es2plus-clients/operator-bss": (url, init) => {
          record(url, init);
          if (init?.method === "DELETE")
            return new Response(null, { status: 204 });
          return json(200, { result: { message: "ok" } });
        },
        "/api/v1/es2plus-clients/lab": () =>
          json(409, { error: "The ES2+ client is in use" }),
      }),
    ),
  );
  return calls;
};

const renderPage = (auth: Auth = adminAuth) =>
  renderWithClient(
    <MemoryRouter>
      <ES2PlusClients />
    </MemoryRouter>,
    auth,
  );

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("ES2PlusClients", () => {
  it("lists the clients, with — for a missing notification URL", async () => {
    serve();
    renderPage();

    expect(
      await screen.findByRole("heading", {
        level: 1,
        name: "ES2+ Clients (2)",
      }),
    ).toBeInTheDocument();
    const grid = screen.getByRole("grid", { name: "ES2+ clients" });
    expect(
      within(grid)
        .getAllByRole("columnheader")
        .map((h) => h.textContent),
    ).toEqual([
      "Name",
      "Function requester identifier",
      "Notification URL",
      "Trust anchor",
      "Trust anchor expires",
      "Actions",
    ]);
    const [, first, second] = within(grid).getAllByRole("row");
    expect(first).toHaveTextContent("operator-bss");
    expect(first).toHaveTextContent("1.3.6.1.4.1.99999.1");
    expect(first).toHaveTextContent("https://bss.example.com/es2plus");
    expect(first).toHaveTextContent("CN=Operator CA,O=Operator");
    expect(first).toHaveTextContent("2036-12-01");
    expect(within(second).getAllByRole("gridcell")[2]).toHaveTextContent(/^—$/);
    expect(screen.queryByText("Updated")).toBeNull();
  });

  it("creates a client", async () => {
    const calls = serve();
    renderPage();

    fireEvent.click(await screen.findByRole("button", { name: "Create" }));
    const dialog = screen.getByRole("dialog", { name: "Create ES2+ Client" });
    const create = within(dialog).getByRole("button", { name: "Create" });
    expect(create).toBeDisabled();

    fireEvent.change(within(dialog).getByRole("textbox", { name: /^Name/ }), {
      target: { value: "new bss" },
    });
    expect(
      within(dialog).getByText(
        "1 to 64 letters, digits, dots, underscores or hyphens.",
      ),
    ).toBeInTheDocument();
    fireEvent.change(within(dialog).getByRole("textbox", { name: /^Name/ }), {
      target: { value: "new-bss" },
    });
    fireEvent.change(
      within(dialog).getByLabelText(/^Function requester identifier/),
      { target: { value: "bss" } },
    );
    expect(
      within(dialog).getByText("A dotted OID, such as 1.3.6.1.4.1.99999.1."),
    ).toBeInTheDocument();
    fireEvent.change(
      within(dialog).getByLabelText(/^Function requester identifier/),
      { target: { value: "1.3.6.1.4.1.99999.3" } },
    );
    fireEvent.change(within(dialog).getByLabelText(/^Trust anchor/), {
      target: { value: PEM },
    });
    expect(create).toBeEnabled();
    fireEvent.change(within(dialog).getByLabelText("Notification URL"), {
      target: { value: "http://bss.example.com" },
    });
    expect(within(dialog).getByText("An https:// URL.")).toBeInTheDocument();
    expect(create).toBeDisabled();
    fireEvent.change(within(dialog).getByLabelText("Notification URL"), {
      target: { value: "https://bss.example.com/notify" },
    });
    fireEvent.click(create);

    await waitFor(() =>
      expect(screen.queryByRole("dialog")).not.toBeInTheDocument(),
    );
    expect(calls).toEqual([
      {
        method: "POST",
        path: "/api/v1/es2plus-clients",
        body: {
          name: "new-bss",
          function_requester_identifier: "1.3.6.1.4.1.99999.3",
          trust_anchor: PEM,
          notification_url: "https://bss.example.com/notify",
        },
      },
    ]);
  });

  it("edits a client without its name", async () => {
    const calls = serve();
    renderPage();

    fireEvent.click(
      await screen.findByRole("button", { name: "Edit operator-bss" }),
    );
    const dialog = screen.getByRole("dialog", { name: "Edit operator-bss" });
    expect(within(dialog).queryByRole("textbox", { name: /^Name/ })).toBeNull();
    expect(within(dialog).getByLabelText(/^Trust anchor/)).toHaveValue(PEM);
    fireEvent.change(within(dialog).getByLabelText("Notification URL"), {
      target: { value: "" },
    });
    fireEvent.click(within(dialog).getByRole("button", { name: "Update" }));

    await waitFor(() =>
      expect(screen.queryByRole("dialog")).not.toBeInTheDocument(),
    );
    expect(calls).toEqual([
      {
        method: "PUT",
        path: "/api/v1/es2plus-clients/operator-bss",
        body: {
          function_requester_identifier: "1.3.6.1.4.1.99999.1",
          trust_anchor: PEM,
          notification_url: "",
        },
      },
    ]);
  });

  it("deletes a client after confirmation, with an empty response", async () => {
    const calls = serve();
    renderPage();

    fireEvent.click(
      await screen.findByRole("button", { name: "Delete operator-bss" }),
    );
    const dialog = screen.getByRole("dialog", { name: "Delete ES2+ Client" });
    expect(dialog).toHaveTextContent("Delete operator-bss?");
    fireEvent.click(within(dialog).getByRole("button", { name: "Delete" }));

    expect(
      await screen.findByText("ES2+ client deleted successfully."),
    ).toBeInTheDocument();
    expect(calls).toEqual([
      { method: "DELETE", path: "/api/v1/es2plus-clients/operator-bss" },
    ]);
  });

  it("shows the reason a delete fails", async () => {
    serve();
    renderPage();

    fireEvent.click(await screen.findByRole("button", { name: "Delete lab" }));
    fireEvent.click(
      within(screen.getByRole("dialog")).getByRole("button", {
        name: "Delete",
      }),
    );

    expect(
      await screen.findByText(
        "Failed to delete ES2+ client: The ES2+ client is in use",
      ),
    ).toBeInTheDocument();
  });

  it("lets a network manager change the clients", async () => {
    serve();
    renderPage(networkManagerAuth);

    expect(
      await screen.findByRole("button", { name: "Edit lab" }),
    ).toBeEnabled();
    expect(screen.getByRole("button", { name: "Create" })).toBeEnabled();
    expect(screen.getByRole("button", { name: "Delete lab" })).toBeEnabled();
  });

  it("disables the changes for a read-only user, with the reason", async () => {
    serve();
    renderPage(readOnlyAuth);

    const create = await screen.findByRole("button", { name: "Create" });
    expect(create).toBeDisabled();
    expect(
      screen.getAllByLabelText("Your role cannot change ES2+ clients.")[0],
    ).toContainElement(create);
    for (const name of [
      "Edit operator-bss",
      "Delete operator-bss",
      "Edit lab",
      "Delete lab",
    ]) {
      const button = await screen.findByRole("button", { name });
      expect(button).toBeDisabled();
      expect(button.parentElement).toHaveAttribute(
        "aria-label",
        `${name}: Your role cannot change ES2+ clients.`,
      );
    }
  });
});
