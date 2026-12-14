import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, fireEvent, renderHook } from "@testing-library/react";
import { IDLE_AFTER_MS, useUserActive } from "@/hooks/useUserActive";

describe("useUserActive", () => {
  beforeEach(() => {
    vi.useFakeTimers();
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it("turns idle without input, and active again on input", () => {
    const { result } = renderHook(() => useUserActive());
    expect(result.current).toBe(true);

    act(() => vi.advanceTimersByTime(IDLE_AFTER_MS - 1));
    expect(result.current).toBe(true);
    act(() => {
      fireEvent.keyDown(window);
    });
    act(() => vi.advanceTimersByTime(IDLE_AFTER_MS - 1));
    expect(result.current).toBe(true);

    act(() => vi.advanceTimersByTime(1));
    expect(result.current).toBe(false);

    act(() => {
      fireEvent.pointerDown(window);
    });
    expect(result.current).toBe(true);
  });
});
