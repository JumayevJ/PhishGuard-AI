let token: string | null = null;
let refreshPromise: Promise<boolean> | null = null;
export function setToken(value: string | null) {
  token = value;
}
function csrf() {
  return (
    document.cookie
      .split("; ")
      .find((x) => x.startsWith("pg_csrf="))
      ?.split("=")[1] ?? ""
  );
}
export async function refreshSession() {
  if (!refreshPromise)
    refreshPromise = (async () => {
      try {
        const r = await fetch("/api/v1/auth/refresh", {
          method: "POST",
          credentials: "include",
          headers: { "X-CSRF-Token": csrf() },
        });
        if (!r.ok) {
          token = null;
          return false;
        }
        const data = await r.json();
        token = data.access_token;
        return true;
      } catch {
        token = null;
        return false;
      } finally {
        refreshPromise = null;
      }
    })();
  return refreshPromise;
}
export async function api<T>(
  path: string,
  options: RequestInit = {},
  retry = true,
): Promise<T> {
  const headers = new Headers(options.headers);
  if (token) headers.set("Authorization", `Bearer ${token}`);
  if (options.body && !(options.body instanceof FormData))
    headers.set("Content-Type", "application/json");
  if (path.startsWith("/auth/")) headers.set("X-CSRF-Token", csrf());
  let response: Response;
  try {
    response = await fetch("/api/v1" + path, {
      ...options,
      headers,
      credentials: "include",
    });
  } catch {
    throw new Error("Unable to connect. Check your connection and try again.");
  }
  if (
    response.status === 401 &&
    retry &&
    !path.startsWith("/auth/") &&
    (await refreshSession())
  )
    return api<T>(path, options, false);
  if (!response.ok) {
    const data = await response.json().catch(() => ({}));
    throw new Error(data.error?.message ?? "Request failed");
  }
  return response.status === 204 ? (undefined as T) : response.json();
}
export async function downloadReport(id: string, format: string) {
  let response = await fetch(`/api/v1/scans/${id}/report?format=${format}`, {
    headers: { Authorization: `Bearer ${token}` },
  });
  if (response.status === 401 && (await refreshSession()))
    response = await fetch(`/api/v1/scans/${id}/report?format=${format}`, {
      headers: { Authorization: `Bearer ${token}` },
    });
  if (!response.ok) throw new Error("Unable to export report");
  const url = URL.createObjectURL(await response.blob());
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = `phishguard-${id}.${format}`;
  anchor.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
