import { describe, expect, it } from "vitest";
import { ApiError } from "../api/client";
import { extractErrorMessage } from "../utils/errors";

describe("extractErrorMessage", () => {
  it("returns message from ApiError instances", () => {
    const err = new ApiError(503, "Pi-hole service unreachable");
    expect(
      extractErrorMessage(err, "Failed to load DNS summary statistics.")
    ).toBe("Pi-hole service unreachable");
  });

  it("returns message from ordinary Error instances when non-empty", () => {
    expect(
      extractErrorMessage(
        new Error("Request timed out"),
        "Failed to load domain rules."
      )
    ).toBe("Request timed out");

    expect(
      extractErrorMessage(new Error("   "), "Failed to load domain rules.")
    ).toBe("Failed to load domain rules.");
  });

  it("falls back to caller-supplied message for unknown error values", () => {
    expect(
      extractErrorMessage("string failure", "Failed to load filter list subscriptions.")
    ).toBe("Failed to load filter list subscriptions.");
    expect(extractErrorMessage(null, "Backend unreachable")).toBe(
      "Backend unreachable"
    );
    expect(extractErrorMessage({ detail: "ignored" }, "Pi-hole metrics unavailable")).toBe(
      "Pi-hole metrics unavailable"
    );
  });
});
