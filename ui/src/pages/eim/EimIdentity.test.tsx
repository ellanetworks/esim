import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import EimIdentity from "@/pages/eim/EimIdentity";
import { identity, PEM, serveEim } from "@/test/eim";
import { readOnlyAuth, renderWithClient } from "@/test/render";

const blobs: { name: string; blob: Blob }[] = [];

beforeEach(() => {
  blobs.length = 0;
  let last: Blob | undefined;
  vi.stubGlobal(
    "URL",
    Object.assign(URL, {
      createObjectURL: (b: Blob) => {
        last = b;
        return "blob:test";
      },
      revokeObjectURL: () => {},
    }),
  );
  vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(function (
    this: HTMLAnchorElement,
  ) {
    if (last) blobs.push({ name: this.download, blob: last });
  });
});

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

const renderPage = () =>
  renderWithClient(
    <MemoryRouter>
      <EimIdentity />
    </MemoryRouter>,
    readOnlyAuth,
  );

describe("EimIdentity", () => {
  it("shows the identity and the public key", async () => {
    serveEim();
    renderPage();

    const card = await screen.findByRole("region", { name: "eIM" });
    expect(card).toHaveTextContent("eIM IDeim.example.com");
    expect(card).toHaveTextContent("eIM ID typeFQDN");
    expect(card).toHaveTextContent("ESipa address0.0.0.0:5051");
    expect(screen.getByLabelText("eIM public key PEM")).toHaveTextContent(
      "BEGIN PUBLIC KEY",
    );
    expect(
      screen.getByRole("button", { name: "Copy eIM public key PEM" }),
    ).toBeInTheDocument();
    expect(identity.public_key).toContain("MFkw");
  });

  it("exports the configuration data as hex, with the CLI's options", async () => {
    const calls = serveEim();
    renderPage();

    await screen.findByRole("region", { name: "eIM" });
    fireEvent.click(
      screen.getByRole("button", { name: "Export configuration data" }),
    );
    const dialog = screen.getByRole("dialog", {
      name: "Export Configuration Data",
    });
    fireEvent.change(
      within(dialog).getByRole("textbox", { name: "Counter value" }),
      { target: { value: "8388608" } },
    );
    expect(
      within(dialog).getByRole("button", { name: "Export" }),
    ).toBeDisabled();
    fireEvent.change(
      within(dialog).getByRole("textbox", { name: "Counter value" }),
      { target: { value: "2" } },
    );
    fireEvent.click(
      within(dialog).getByRole("checkbox", { name: /association token/ }),
    );
    fireEvent.change(
      within(dialog).getByRole("textbox", { name: "Trusted TLS certificate" }),
      { target: { value: PEM } },
    );
    fireEvent.change(
      within(dialog).getByRole("textbox", { name: "eUICC CI PKID" }),
      { target: { value: "F54172BDF98A95D65CBEB88A38A1C11D800A85C3" } },
    );
    fireEvent.click(within(dialog).getByRole("button", { name: "Export" }));

    await waitFor(() => expect(blobs).toHaveLength(1));
    expect(blobs[0].name).toBe("eim-configuration-data.hex");
    expect(await blobs[0].blob.text()).toBe("A003020101\n");
    expect(calls).toEqual([
      {
        method: "POST",
        path: "/api/v1/eim/configuration-data",
        body: {
          counter_value: 2,
          association_token: true,
          trusted_tls_certificate: PEM,
          euicc_ci_pkid: "F54172BDF98A95D65CBEB88A38A1C11D800A85C3",
          add_initial_eim_request: false,
        },
      },
    ]);
  });

  it("exports an AddInitialEimRequest as DER", async () => {
    serveEim();
    renderPage();

    await screen.findByRole("region", { name: "eIM" });
    fireEvent.click(
      screen.getByRole("button", { name: "Export configuration data" }),
    );
    const dialog = screen.getByRole("dialog", {
      name: "Export Configuration Data",
    });
    fireEvent.click(
      within(dialog).getByRole("checkbox", { name: /AddInitialEimRequest/ }),
    );
    fireEvent.click(within(dialog).getByRole("radio", { name: "DER" }));
    fireEvent.click(within(dialog).getByRole("button", { name: "Export" }));

    await waitFor(() => expect(blobs).toHaveLength(1));
    expect(blobs[0].name).toBe("add-initial-eim-request.der");
    expect([...new Uint8Array(await blobs[0].blob.arrayBuffer())]).toEqual([
      0xa0, 0x03, 0x02, 0x01, 0x01,
    ]);
  });
});
