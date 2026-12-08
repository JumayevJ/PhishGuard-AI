import { afterEach, describe, expect, it, vi } from "vitest";
import { api, setToken } from "./api";
afterEach(() => {
  vi.unstubAllGlobals();
  setToken(null);
});
describe("API client", () => {
  it("sends bearer tokens without local storage", async () => {
    const fetcher = vi
      .fn()
      .mockResolvedValue(
        new Response(JSON.stringify({ ok: true }), { status: 200 }),
      );
    vi.stubGlobal("fetch", fetcher);
    setToken("short-lived-access");
    await api("/scans");
    expect(fetcher.mock.calls[0][1].headers.get("Authorization")).toBe(
      "Bearer short-lived-access",
    );
    expect(localStorage.length).toBe(0);
  });
  it("shows the backend error message", async () => {
    vi.stubGlobal(
      "fetch",
      vi
        .fn()
        .mockResolvedValue(
          new Response(
            JSON.stringify({ error: { message: "File exceeds 1 MB" } }),
            { status: 413 },
          ),
        ),
    );
    await expect(api("/scan/email/upload")).rejects.toThrow(
      "File exceeds 1 MB",
    );
  });
  it("explains a connection failure", async () => {
    vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new TypeError("network")));
    await expect(api("/scans")).rejects.toThrow("Unable to connect");
  });
});
