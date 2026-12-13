import { render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { AnimatedNumber } from "@/design-system/components/AnimatedNumber";

describe("AnimatedNumber", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("shows current values immediately when reduced motion is requested", async () => {
    vi.stubGlobal(
      "matchMedia",
      vi.fn(() => ({
        matches: true,
        addEventListener: vi.fn(),
        removeEventListener: vi.fn(),
      })),
    );

    const { rerender } = render(<AnimatedNumber value="42" />);
    expect(await screen.findByText("42")).toBeInTheDocument();

    rerender(<AnimatedNumber value="9" />);
    expect(await screen.findByText("9")).toBeInTheDocument();
  });
});
