import { describe, expect, it } from "vitest";
import { screen } from "@testing-library/react";
import ProfileActions from "@/components/eim/ProfileActions";
import { EID } from "@/test/eim";
import { adminAuth, readOnlyAuth, renderWithClient } from "@/test/render";

const buttons = () =>
  screen.getAllByRole("button").map((b) => ({
    label: b.getAttribute("aria-label"),
    disabled: (b as HTMLButtonElement).disabled,
  }));

describe("ProfileActions", () => {
  it("shows every action disabled on a row without an ICCID", () => {
    renderWithClient(
      <ProfileActions
        eid={EID}
        profile={{ state: "disabled", fallback_attribute: false }}
      />,
      adminAuth,
    );

    expect(buttons()).toEqual([
      { label: "Enable profile", disabled: true },
      { label: "Disable profile", disabled: true },
      { label: "Set fallback for profile", disabled: true },
      { label: "Delete profile", disabled: true },
    ]);
    expect(
      screen.getByLabelText("Enable profile: The profile has no ICCID."),
    ).toContainElement(screen.getByRole("button", { name: "Enable profile" }));
  });

  it("gives the role reason before the state reason", () => {
    renderWithClient(
      <ProfileActions
        eid={EID}
        profile={{ iccid: "89", state: "enabled", fallback_attribute: true }}
      />,
      readOnlyAuth,
    );

    expect(buttons().every((b) => b.disabled)).toBe(true);
    expect(
      screen.getByLabelText("Enable profile 89: Your role cannot queue PSMOs."),
    ).toBeInTheDocument();
    expect(
      screen.getByLabelText(
        "Unset fallback for profile 89: Your role cannot queue PSMOs.",
      ),
    ).toBeInTheDocument();
  });
});
