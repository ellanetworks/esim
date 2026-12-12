import { describe, expect, it } from "vitest";
import { render, screen } from "@testing-library/react";
import { ProfileStateChip, profileStateColors } from "@/components/chips";
import { profileStateLabels, type ProfileState } from "@/queries/profiles";

describe("ProfileStateChip", () => {
  it("colors each profile state", () => {
    expect(profileStateColors).toEqual({
      available: "default",
      allocated: "info",
      linked: "info",
      confirmed: "info",
      released: "primary",
      downloaded: "warning",
      installed: "success",
      error: "error",
      unavailable: "default",
    });
  });

  it.each(Object.keys(profileStateLabels) as ProfileState[])(
    "shows the label of %s in its color",
    (state) => {
      render(<ProfileStateChip state={state} />);
      const chip = screen
        .getByText(profileStateLabels[state])
        .closest(".MuiChip-root");
      expect(chip).toHaveClass("MuiChip-sizeSmall");
      const color = profileStateColors[state] ?? "default";
      expect(chip).toHaveClass(
        `MuiChip-color${color[0].toUpperCase()}${color.slice(1)}`,
      );
    },
  );
});
