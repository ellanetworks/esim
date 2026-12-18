import { afterEach, describe, expect, it, vi } from "vitest";
import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import type { Auth } from "@/contexts/AuthContext";
import EUICCs from "@/pages/eim/EUICCs";
import { EID, OTHER_EID, PEM, serveEim } from "@/test/eim";
import {
  adminAuth,
  networkManagerAuth,
  readOnlyAuth,
  renderWithClient,
} from "@/test/render";

const renderAt = (path: string, auth: Auth = adminAuth) =>
  renderWithClient(
    <MemoryRouter initialEntries={[path]}>
      <Routes>
        <Route path="/euiccs" element={<EUICCs />} />
      </Routes>
    </MemoryRouter>,
    auth,
  );

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("EUICCs", () => {
  it("lists the eUICCs, each a link to its page", async () => {
    serveEim();
    renderAt("/euiccs");

    expect(
      await screen.findByRole("heading", { level: 1, name: "eUICCs (2)" }),
    ).toBeInTheDocument();
    const grid = screen.getByRole("grid", { name: "eUICCs" });
    expect(
      within(grid)
        .getAllByRole("columnheader")
        .map((h) => h.textContent),
    ).toEqual([
      "EID",
      "Counter value",
      "Certificates",
      "Last seen",
      "Registered",
    ]);
    expect(
      await within(grid).findByRole("link", { name: EID }),
    ).toHaveAttribute("href", `/euiccs/${EID}`);
    const [, first, second] = within(grid).getAllByRole("row");
    expect(first).toHaveTextContent("Known");
    expect(first).toHaveTextContent("2026-12-02 08:30:00");
    expect(second).toHaveTextContent("Not yet known");
    expect(second).toHaveTextContent("Never");
  });

  it("filters by EID prefix, and flags a prefix that is not digits", async () => {
    const calls = serveEim();
    renderAt("/euiccs");

    const filter = await screen.findByRole("textbox", {
      name: "EID starts with",
    });
    fireEvent.change(filter, { target: { value: OTHER_EID.slice(0, 30) } });
    expect(
      await screen.findByRole("heading", { level: 1, name: "eUICCs (1)" }),
    ).toBeInTheDocument();
    expect(calls.at(-1)?.query).toContain(`eid=${OTHER_EID.slice(0, 30)}`);

    fireEvent.change(filter, { target: { value: "89x" } });
    expect(screen.getByText("Up to 32 digits.")).toBeInTheDocument();
  });

  it("registers an eUICC with its certificates", async () => {
    const calls = serveEim();
    renderAt("/euiccs");

    fireEvent.click(await screen.findByRole("button", { name: "Register" }));
    const dialog = screen.getByRole("dialog", { name: "Register eUICC" });
    const register = within(dialog).getByRole("button", { name: "Register" });
    expect(register).toBeDisabled();

    fireEvent.change(within(dialog).getByRole("textbox", { name: /^EID/ }), {
      target: { value: "1234" },
    });
    expect(within(dialog).getByText("32 digits.")).toBeInTheDocument();
    fireEvent.change(within(dialog).getByRole("textbox", { name: /^EID/ }), {
      target: { value: OTHER_EID },
    });
    expect(register).toBeEnabled();
    fireEvent.change(
      within(dialog).getByRole("textbox", { name: "Counter value" }),
      { target: { value: "8388607" } },
    );
    expect(within(dialog).getByText("0 to 8388606.")).toBeInTheDocument();
    expect(register).toBeDisabled();
    fireEvent.change(
      within(dialog).getByRole("textbox", { name: "Counter value" }),
      { target: { value: "5" } },
    );
    fireEvent.change(
      within(dialog).getByRole("textbox", { name: "eUICC certificate" }),
      { target: { value: PEM } },
    );
    expect(
      within(dialog).getByText("Give both certificates, or neither."),
    ).toBeInTheDocument();
    expect(register).toBeDisabled();
    fireEvent.change(
      within(dialog).getByRole("textbox", { name: "EUM certificate" }),
      { target: { value: PEM } },
    );
    fireEvent.click(register);

    await waitFor(() =>
      expect(screen.queryByRole("dialog")).not.toBeInTheDocument(),
    );
    expect(calls.filter((c) => c.method === "POST")).toEqual([
      {
        method: "POST",
        path: "/api/v1/euiccs",
        body: {
          eid: OTHER_EID,
          counter_value: 5,
          euicc_certificate: PEM,
          eum_certificate: PEM,
        },
      },
    ]);
    expect(
      await screen.findByText("eUICC registered successfully."),
    ).toBeInTheDocument();
  });

  it.each([
    ["Network Manager", networkManagerAuth, true],
    ["Read Only", readOnlyAuth, false],
  ])("lets a %s register: %s", async (_name, auth, allowed) => {
    serveEim();
    renderAt("/euiccs", auth);

    const register = await screen.findByRole("button", { name: "Register" });
    if (allowed) expect(register).toBeEnabled();
    else {
      expect(register).toBeDisabled();
      expect(
        screen.getByLabelText("Your role cannot change eUICCs."),
      ).toContainElement(register);
    }
  });
});
