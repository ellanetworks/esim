import { afterEach, describe, expect, it, vi } from "vitest";
import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import type { Auth } from "@/contexts/AuthContext";
import EimPackageDetail from "@/pages/eim/EimPackageDetail";
import EimPackages from "@/pages/eim/EimPackages";
import { EID, ICCID, OTHER_EID, serveEim } from "@/test/eim";
import { adminAuth, readOnlyAuth, renderWithClient } from "@/test/render";

const renderAt = (path: string, auth: Auth = adminAuth) =>
  renderWithClient(
    <MemoryRouter initialEntries={[path]}>
      <Routes>
        <Route path="/packages" element={<EimPackages />} />
        <Route path="/packages/:id" element={<EimPackageDetail />} />
      </Routes>
    </MemoryRouter>,
    auth,
  );

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("EimPackages", () => {
  it("lists the packages, newest first", async () => {
    serveEim();
    renderAt("/packages");

    expect(
      await screen.findByRole("heading", { level: 1, name: "Packages (4)" }),
    ).toBeInTheDocument();
    const grid = screen.getByRole("grid", { name: "Packages" });
    expect(
      within(grid)
        .getAllByRole("columnheader")
        .map((h) => h.textContent),
    ).toEqual([
      "Package",
      "EID",
      "Kind",
      "State",
      "Counter value",
      "Deliveries",
      "Created by",
      "Created",
    ]);
    await waitFor(() =>
      expect(within(grid).getAllByRole("row")).toHaveLength(5),
    );
    const [, first, , , last] = within(grid).getAllByRole("row");
    expect(first).toHaveTextContent("Download");
    expect(first).toHaveTextContent("Queued");
    expect(first).toHaveTextContent("—");
    expect(last).toHaveTextContent("eCO");
    expect(last).toHaveTextContent("Failed");
    expect(within(grid).getByRole("link", { name: "2" })).toHaveAttribute(
      "href",
      "/packages/2",
    );
    expect(within(grid).getAllByRole("link", { name: EID })[0]).toHaveAttribute(
      "href",
      `/euiccs/${EID}`,
    );
  });

  it("filters by state and kind", async () => {
    serveEim();
    renderAt("/packages");

    fireEvent.mouseDown(
      await screen.findByRole("combobox", { name: /^State/ }),
    );
    fireEvent.click(await screen.findByRole("option", { name: "Queued" }));
    expect(
      await screen.findByRole("heading", { level: 1, name: "Packages (2)" }),
    ).toBeInTheDocument();

    fireEvent.mouseDown(screen.getByRole("combobox", { name: /^Kind/ }));
    fireEvent.click(await screen.findByRole("option", { name: "Download" }));
    expect(
      await screen.findByRole("heading", { level: 1, name: "Packages (1)" }),
    ).toBeInTheDocument();
  });

  it("filters by EID, once it has 32 digits", async () => {
    serveEim();
    renderAt("/packages");

    const eid = await screen.findByRole("textbox", { name: "EID" });
    fireEvent.change(eid, { target: { value: "8904" } });
    expect(screen.getByText("32 digits.")).toBeInTheDocument();
    fireEvent.change(eid, { target: { value: "8".repeat(32) } });
    expect(screen.getByText("Invalid EID check digits")).toBeInTheDocument();
    fireEvent.change(eid, { target: { value: OTHER_EID } });
    expect(
      await screen.findByRole("heading", { level: 1, name: "Packages (0)" }),
    ).toBeInTheDocument();
  });

  it("opens with the filters of the URL", async () => {
    serveEim();
    renderAt(`/packages?eid=${EID}&kind=eco`);

    expect(
      await screen.findByRole("heading", { level: 1, name: "Packages (1)" }),
    ).toBeInTheDocument();
    expect(screen.getByRole("textbox", { name: "EID" })).toHaveValue(EID);
  });
});

describe("EimPackageDetail", () => {
  it("says why a package failed", async () => {
    serveEim();
    renderAt("/packages/1");

    const card = await screen.findByRole("region", { name: "Package" });
    expect(
      within(card).getByText("Reason").nextElementSibling,
    ).toHaveTextContent("No result after 3 deliveries");
  });

  it("shows the package, its DER and its verified results", async () => {
    serveEim();
    renderAt("/packages/2");

    const card = await screen.findByRole("region", { name: "Package" });
    expect(card).toHaveTextContent("Transaction ID0A0B");
    expect(card).toHaveTextContent("Done");
    expect(within(card).getByRole("link", { name: EID })).toHaveAttribute(
      "href",
      `/euiccs/${EID}`,
    );
    const cancel = within(card).getByRole("button", {
      name: "Cancel package 2",
    });
    expect(cancel).toBeDisabled();
    expect(
      within(card).getByLabelText(
        "Only queued or delivered packages and downloads in progress can be cancelled.",
      ),
    ).toContainElement(cancel);
    expect(screen.getByLabelText("Package DER in base64")).toHaveTextContent(
      "MAoCAQE=",
    );
    expect(
      screen.getByRole("button", { name: "Copy Package DER in base64" }),
    ).toBeInTheDocument();

    const result = screen.getByRole("region", { name: "Result 11" });
    expect(result).toHaveTextContent("VerifiedYes");
    expect(result).toHaveTextContent("Outcomeexecuted");
    const commands = within(result).getByRole("table", {
      name: "Commands of result 11",
    });
    expect(commands).toHaveTextContent("listProfileInfo");
    expect(commands).toHaveTextContent("1 profiles");
    expect(
      within(result).getByRole("table", { name: "Profiles of result 11" }),
    ).toHaveTextContent(ICCID);
    expect(screen.getByLabelText("Result 11 DER in base64")).toHaveTextContent(
      "vy0DAgEB",
    );
  });

  it("cancels a queued package, unless the role cannot", async () => {
    const calls = serveEim();
    renderAt("/packages/3");

    const card = await screen.findByRole("region", { name: "Package" });
    fireEvent.click(
      within(card).getByRole("button", { name: "Cancel package 3" }),
    );
    fireEvent.click(
      within(screen.getByRole("dialog", { name: "Cancel Package" })).getByRole(
        "button",
        { name: "Cancel package" },
      ),
    );
    await waitFor(() =>
      expect(calls).toEqual([
        { method: "POST", path: "/api/v1/packages/3/cancel" },
      ]),
    );
    expect(screen.getByText("No result yet.")).toBeInTheDocument();
  });

  it("disables cancel for Read Only", async () => {
    serveEim();
    renderAt("/packages/3", readOnlyAuth);

    const card = await screen.findByRole("region", { name: "Package" });
    expect(
      within(card).getByRole("button", { name: "Cancel package 3" }),
    ).toBeDisabled();
  });
});
