import { afterEach, describe, expect, it, vi } from "vitest";
import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import ES2PlusClientDetail from "@/pages/ES2PlusClientDetail";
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
            return json(201, {
              result: { message: "ES2+ client created successfully" },
            });
          }
          return json(200, { result: page([bss, lab]) });
        },
        "/api/v1/es2plus-clients/operator-bss": (url, init) => {
          if (init?.method === "DELETE") {
            record(url, init);
            return json(200, {
              result: { message: "ES2+ client deleted successfully" },
            });
          }
          if (init?.method === "PUT") {
            record(url, init);
            return json(409, {
              error: "Another ES2+ client uses this trust anchor",
            });
          }
          return json(200, { result: bss });
        },
        "/api/v1/es2plus-clients/lab": (url, init) => {
          if (init?.method === "DELETE") {
            record(url, init);
            return json(409, { error: "Orders use this ES2+ client" });
          }
          if (init?.method === "PUT") {
            record(url, init);
            return json(200, {
              result: { message: "ES2+ client updated successfully" },
            });
          }
          return json(200, { result: lab });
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
        <Route path="/es2plus-clients" element={<ES2PlusClients />} />
        <Route
          path="/es2plus-clients/:name"
          element={<ES2PlusClientDetail />}
        />
      </Routes>
    </MemoryRouter>,
    auth,
  );

const row = (label: string) => screen.getByText(label).nextElementSibling;

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("ES2PlusClients", () => {
  it("lists the clients, with — for a missing notification URL", async () => {
    serve();
    renderAt("/es2plus-clients");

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
    ]);
    await waitFor(() =>
      expect(within(grid).getAllByRole("row")).toHaveLength(3),
    );
    const [, first, second] = within(grid).getAllByRole("row");
    expect(first).toHaveTextContent("operator-bss");
    expect(first).toHaveTextContent("1.3.6.1.4.1.99999.1");
    expect(first).toHaveTextContent("https://bss.example.com/es2plus");
    expect(first).toHaveTextContent("CN=Operator CA,O=Operator");
    expect(first).toHaveTextContent("2036-12-01");
    expect(within(second).getAllByRole("gridcell")[2]).toHaveTextContent(/^—$/);
    expect(within(grid).queryAllByRole("button")).toHaveLength(0);
    expect(screen.queryByText("Updated")).toBeNull();
  });

  it("links each name to its detail page", async () => {
    serve();
    renderAt("/es2plus-clients");

    fireEvent.click(await screen.findByRole("link", { name: "operator-bss" }));

    expect(
      await screen.findByRole("heading", {
        level: 1,
        name: "ES2+ Clients / operator-bss",
      }),
    ).toBeInTheDocument();
  });

  it("creates a client", async () => {
    const calls = serve();
    renderAt("/es2plus-clients");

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

  it("disables Create for a network manager and a read-only user, with the reason", async () => {
    for (const auth of [networkManagerAuth, readOnlyAuth]) {
      serve();
      const { unmount } = renderAt("/es2plus-clients", auth);

      const create = await screen.findByRole("button", { name: "Create" });
      expect(create).toBeDisabled();
      expect(
        screen.getByLabelText("Your role cannot change ES2+ clients."),
      ).toContainElement(create);
      unmount();
      vi.unstubAllGlobals();
    }
  });
});

describe("ES2PlusClientDetail", () => {
  it("shows the client, with its trust anchor and — for a missing notification URL", async () => {
    serve();
    renderAt("/es2plus-clients/lab");

    expect(
      await screen.findByRole("heading", {
        level: 1,
        name: "ES2+ Clients / lab",
      }),
    ).toBeInTheDocument();
    const card = await screen.findByRole("region", { name: "ES2+ Client" });
    expect(within(card).getByText("Name").nextElementSibling).toHaveTextContent(
      /^lab$/,
    );
    expect(row("Function requester identifier")).toHaveTextContent(
      /^1\.3\.6\.1\.4\.1\.99999\.2$/,
    );
    expect(row("Notification URL")).toHaveTextContent(/^—$/);
    expect(row("Trust anchor subject")).toHaveTextContent(/^CN=Lab CA$/);
    expect(row("Trust anchor expires")).toHaveTextContent("2036-12-01");
    expect(screen.getByLabelText("Trust anchor PEM")).toHaveTextContent(
      "-----BEGIN CERTIFICATE----- MIIB -----END CERTIFICATE-----",
    );
    expect(
      screen.getByRole("button", { name: "Copy trust anchor" }),
    ).toBeEnabled();
    expect(screen.queryByText("Updated")).toBeNull();
  });

  it("edits a client without its name", async () => {
    const calls = serve();
    renderAt("/es2plus-clients/lab");

    await screen.findByRole("region", { name: "ES2+ Client" });
    fireEvent.click(screen.getByRole("button", { name: "Edit" }));
    const dialog = screen.getByRole("dialog", { name: "Edit ES2+ Client" });
    expect(within(dialog).queryByRole("textbox", { name: /^Name/ })).toBeNull();
    expect(within(dialog).getByLabelText(/^Trust anchor/)).toHaveValue(PEM);
    fireEvent.change(within(dialog).getByLabelText("Notification URL"), {
      target: { value: "https://lab.example.com/es2plus" },
    });
    fireEvent.click(within(dialog).getByRole("button", { name: "Update" }));

    await waitFor(() =>
      expect(screen.queryByRole("dialog")).not.toBeInTheDocument(),
    );
    expect(calls).toEqual([
      {
        method: "PUT",
        path: "/api/v1/es2plus-clients/lab",
        body: {
          function_requester_identifier: "1.3.6.1.4.1.99999.2",
          trust_anchor: PEM,
          notification_url: "https://lab.example.com/es2plus",
        },
      },
    ]);
  });

  it("shows in the dialog that another client uses the trust anchor", async () => {
    serve();
    renderAt("/es2plus-clients/operator-bss");

    await screen.findByRole("region", { name: "ES2+ Client" });
    fireEvent.click(screen.getByRole("button", { name: "Edit" }));
    const dialog = screen.getByRole("dialog", { name: "Edit ES2+ Client" });
    fireEvent.click(within(dialog).getByRole("button", { name: "Update" }));

    expect(
      await within(dialog).findByText(
        /Another ES2\+ client uses this trust anchor/,
      ),
    ).toBeInTheDocument();
  });

  it("deletes a client after confirmation and goes back to the list", async () => {
    const calls = serve();
    renderAt("/es2plus-clients/operator-bss");

    await screen.findByRole("region", { name: "ES2+ Client" });
    fireEvent.click(screen.getByRole("button", { name: "Delete" }));
    const dialog = screen.getByRole("dialog", { name: "Delete ES2+ Client" });
    expect(dialog).toHaveTextContent("Delete operator-bss?");
    fireEvent.click(within(dialog).getByRole("button", { name: "Delete" }));

    expect(
      await screen.findByText("ES2+ client deleted successfully."),
    ).toBeInTheDocument();
    expect(
      await screen.findByRole("heading", {
        level: 1,
        name: "ES2+ Clients (2)",
      }),
    ).toBeInTheDocument();
    expect(calls).toEqual([
      { method: "DELETE", path: "/api/v1/es2plus-clients/operator-bss" },
    ]);
  });

  it("shows that orders use the client when the delete fails", async () => {
    serve();
    renderAt("/es2plus-clients/lab");

    await screen.findByRole("region", { name: "ES2+ Client" });
    fireEvent.click(screen.getByRole("button", { name: "Delete" }));
    fireEvent.click(
      within(screen.getByRole("dialog")).getByRole("button", {
        name: "Delete",
      }),
    );

    expect(
      await screen.findByText(
        "Failed to delete ES2+ client: Orders use this ES2+ client",
      ),
    ).toBeInTheDocument();
    expect(
      screen.getByRole("heading", { level: 1, name: "ES2+ Clients / lab" }),
    ).toBeInTheDocument();
  });

  it("disables Edit and Delete for a network manager and a read-only user, with the reason", async () => {
    for (const auth of [networkManagerAuth, readOnlyAuth]) {
      serve();
      const { unmount } = renderAt("/es2plus-clients/lab", auth);

      await screen.findByRole("region", { name: "ES2+ Client" });
      for (const name of ["Edit", "Delete"]) {
        const button = screen.getByRole("button", { name });
        expect(button).toBeDisabled();
        expect(button.parentElement).toHaveAttribute(
          "aria-label",
          "Your role cannot change ES2+ clients.",
        );
      }
      expect(
        screen.getByRole("button", { name: "Copy trust anchor" }),
      ).toBeEnabled();
      unmount();
      vi.unstubAllGlobals();
    }
  });
});
