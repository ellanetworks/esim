import { afterEach, describe, expect, it, vi } from "vitest";
import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import AuditLogs, { NO_RETENTION_WRITE } from "@/pages/AuditLogs";
import { page } from "@/test/fixtures";
import { auditorAuth, json, renderWithClient, stubApi } from "@/test/render";

const logs = [
  {
    id: "2",
    timestamp: "2026-09-29T10:00:00.000Z",
    level: "INFO",
    user: "admin@example.com",
    action: "create_user",
    ip: "192.0.2.1",
    details: "User noc@example.com created with role 2",
  },
  {
    id: "1",
    timestamp: "2026-09-29T09:00:00.000Z",
    level: "INFO",
    user: "system",
    action: "unlock_encryption_keys",
    ip: "",
    details: "Encryption keys unlocked",
  },
];

const serve = () => {
  const calls: {
    method: string;
    path: string;
    params: URLSearchParams;
    body?: unknown;
  }[] = [];
  vi.stubGlobal(
    "fetch",
    vi.fn(
      stubApi({
        "/api/v1/logs/audit": (url, init) => {
          calls.push({
            method: String(init?.method),
            path: url.pathname,
            params: url.searchParams,
          });
          return json(200, { result: page(logs) });
        },
        "/api/v1/logs/audit/retention": (url, init) => {
          if (init?.method === "PUT") {
            calls.push({
              method: "PUT",
              path: url.pathname,
              params: url.searchParams,
              body: JSON.parse(String(init.body)),
            });
            return json(200, { result: { message: "updated" } });
          }
          return json(200, { result: { days: 7 } });
        },
        "/api/v1/users": () =>
          json(200, {
            result: page([
              { email: "admin@example.com", role_id: 1 },
              { email: "noc@example.com", role_id: 2 },
            ]),
          }),
      }),
    ),
  );
  return calls;
};

const renderAt = (
  path: string,
  auth = undefined as Parameters<typeof renderWithClient>[1],
) =>
  renderWithClient(
    <MemoryRouter initialEntries={[path]}>
      <Routes>
        <Route path="/audit-logs" element={<AuditLogs />} />
      </Routes>
    </MemoryRouter>,
    auth,
  );

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("AuditLogs", () => {
  it("lists the audit logs of the last 7 days", async () => {
    const calls = serve();
    renderAt("/audit-logs");

    expect(
      await screen.findByRole("heading", { level: 1, name: "Audit Logs" }),
    ).toBeInTheDocument();
    expect(
      await screen.findByRole("link", { name: "admin@example.com" }),
    ).toHaveAttribute("href", "/users/admin%40example.com");
    expect(screen.getByText("unlock_encryption_keys")).toBeInTheDocument();
    expect(screen.getByText("system")).toBeInTheDocument();
    expect(screen.getByText("—")).toBeInTheDocument();
    expect(await screen.findByText("7")).toBeInTheDocument();

    const params = calls[0].params;
    expect(params.get("page")).toBe("1");
    expect(params.get("per_page")).toBe("25");
    const start = Date.parse(params.get("start") ?? "");
    expect(Date.now() - start).toBeGreaterThanOrEqual(7 * 24 * 3600_000);
    expect(Date.now() - start).toBeLessThan(7 * 24 * 3600_000 + 60_000);
  });

  it("filters by user and action from the URL", async () => {
    const calls = serve();
    renderAt("/audit-logs?user=noc%40example.com&action=auth_login&range=1h");

    await waitFor(() => expect(calls.length).toBeGreaterThan(0));
    const params = calls[0].params;
    expect(params.get("user")).toBe("noc@example.com");
    expect(params.get("action")).toBe("auth_login");
    expect(Date.now() - Date.parse(params.get("start") ?? "")).toBeLessThan(
      3600_000 + 60_000,
    );
  });

  it("sends a custom absolute range from the URL", async () => {
    const calls = serve();
    renderAt(
      "/audit-logs?range=custom&start=2026-09-01T00:00:00.000Z&end=2026-09-02T00:00:00.000Z",
    );

    await waitFor(() => expect(calls.length).toBeGreaterThan(0));
    expect(calls[0].params.get("start")).toBe("2026-09-01T00:00:00.000Z");
    expect(calls[0].params.get("end")).toBe("2026-09-02T00:00:00.000Z");
    expect(
      screen.getByRole("button", { name: /^Time range: Sep 1/ }),
    ).toBeInTheDocument();
  });

  it("lets an Auditor update the retention policy", async () => {
    const calls = serve();
    renderAt("/audit-logs", auditorAuth);

    await screen.findByText("7");
    fireEvent.click(
      screen.getByRole("button", { name: "Edit audit log retention" }),
    );
    const dialog = screen.getByRole("dialog");
    const days = within(dialog).getByLabelText("Days", { exact: false });
    fireEvent.change(days, { target: { value: "3" } });
    expect(
      within(dialog).getByText("Logs older than 3 days will be deleted."),
    ).toBeInTheDocument();
    fireEvent.change(days, { target: { value: "30" } });
    fireEvent.click(within(dialog).getByRole("button", { name: "Update" }));

    await waitFor(() =>
      expect(screen.queryByRole("dialog")).not.toBeInTheDocument(),
    );
    expect(calls.filter((c) => c.method === "PUT")).toEqual([
      expect.objectContaining({ body: { days: 30 } }),
    ]);
  });

  it("does not let other roles edit the retention policy", async () => {
    serve();
    renderAt("/audit-logs");

    await screen.findByText("7");
    const edit = screen.getByRole("button", {
      name: "Edit audit log retention",
    });
    expect(edit).toBeDisabled();
    expect(NO_RETENTION_WRITE).toBe(
      "Your role cannot change the retention policy.",
    );
  });

  it("shows an Auditor the users as text, without listing users", async () => {
    serve();
    renderAt("/audit-logs", auditorAuth);

    expect(await screen.findByText("admin@example.com")).toBeInTheDocument();
    expect(
      screen.queryByRole("link", { name: "admin@example.com" }),
    ).not.toBeInTheDocument();
    expect(
      vi
        .mocked(fetch)
        .mock.calls.some(([input]) => String(input).includes("/api/v1/users")),
    ).toBe(false);
  });
});
