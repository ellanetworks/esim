import { describe, expect, it, vi } from "vitest";
import { fireEvent, screen, waitFor } from "@testing-library/react";
import ReasonDialog from "@/components/ReasonDialog";
import { renderWithClient } from "@/test/render";

describe("ReasonDialog", () => {
  it("reads the value with the reason given", async () => {
    const read = vi.fn(async (reason: string) => `value for ${reason}`);
    const onRead = vi.fn();
    const onClose = vi.fn();
    renderWithClient(
      <ReasonDialog
        title="Reveal Codes"
        description="Why do you need the codes?"
        read={read}
        onRead={onRead}
        onClose={onClose}
      />,
    );

    const reveal = screen.getByRole("button", { name: "Reveal" });
    expect(screen.getByText("Why do you need the codes?")).toBeVisible();
    expect(reveal).toBeDisabled();

    fireEvent.change(screen.getByLabelText(/^Reason/), {
      target: { value: "   " },
    });
    expect(reveal).toBeDisabled();

    fireEvent.change(screen.getByLabelText(/^Reason/), {
      target: { value: " Ticket 42 " },
    });
    fireEvent.click(reveal);

    await waitFor(() =>
      expect(onRead).toHaveBeenCalledWith("value for Ticket 42"),
    );
    expect(read).toHaveBeenCalledWith("Ticket 42");
    expect(onClose).toHaveBeenCalled();
  });

  it("shows why the read failed", async () => {
    const onClose = vi.fn();
    renderWithClient(
      <ReasonDialog
        title="Reveal Codes"
        description="Why do you need the codes?"
        read={() => Promise.reject(new Error("Failed to store the audit log"))}
        onRead={vi.fn()}
        onClose={onClose}
      />,
    );

    fireEvent.change(screen.getByLabelText(/^Reason/), {
      target: { value: "Support" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Reveal" }));

    expect(
      await screen.findByText(/Failed to store the audit log/),
    ).toBeVisible();
    expect(onClose).not.toHaveBeenCalled();
  });

  it("refuses a reason that is too long", () => {
    renderWithClient(
      <ReasonDialog
        title="Reveal Codes"
        description="Why do you need the codes?"
        read={vi.fn()}
        onRead={vi.fn()}
        onClose={vi.fn()}
      />,
    );

    fireEvent.change(screen.getByLabelText(/^Reason/), {
      target: { value: "a".repeat(257) },
    });

    expect(screen.getByText("At most 256 bytes.")).toBeVisible();
    expect(screen.getByRole("button", { name: "Reveal" })).toBeDisabled();
  });
});
