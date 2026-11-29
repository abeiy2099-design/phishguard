// Browser calls go to same-origin /api/*; next.config.ts rewrites them to the FastAPI service,
// so session cookies stay first-party.

export class ApiError extends Error {
  constructor(
    public status: number,
    message: string,
  ) {
    super(message);
  }
}

const UNSAFE = new Set(["POST", "PUT", "PATCH", "DELETE"]);

function csrfCookie(): string {
  return document.cookie.split("; ").find((c) => c.startsWith("pg_csrf="))?.slice("pg_csrf=".length) ?? "";
}

function messageFrom(detail: unknown, status: number): string {
  if (typeof detail === "string") return detail;
  // FastAPI validation errors: [{ msg: "Value error, Use at least 12 characters", ... }]
  if (Array.isArray(detail) && typeof detail[0]?.msg === "string") return detail[0].msg.replace(/^Value error, /, "");
  return `Request failed (${status})`;
}

export async function api<T>(path: string, init: RequestInit & { json?: unknown } = {}): Promise<T> {
  const { json, ...rest } = init;
  const method = (rest.method ?? (json !== undefined ? "POST" : "GET")).toUpperCase();
  const headers: Record<string, string> = { Accept: "application/json" };
  if (json !== undefined) headers["Content-Type"] = "application/json";
  if (UNSAFE.has(method)) {
    if (!csrfCookie()) await fetch("/api/auth/csrf", { credentials: "same-origin" });
    headers["X-CSRF-Token"] = csrfCookie();
  }

  const res = await fetch(`/api${path}`, {
    ...rest,
    method,
    credentials: "same-origin",
    headers: { ...headers, ...(rest.headers as Record<string, string>) },
    body: json !== undefined ? JSON.stringify(json) : rest.body,
  });
  const body: unknown = res.headers.get("content-type")?.includes("application/json") ? await res.json() : null;
  if (!res.ok) throw new ApiError(res.status, messageFrom((body as { detail?: unknown } | null)?.detail, res.status));
  return body as T;
}

export interface User {
  id: string;
  email: string;
  is_admin: boolean;
  totp_enabled: boolean;
}

/** Only allow same-site relative paths as post-login destinations. */
export function safeNext(next: string | null): string {
  return next && next.startsWith("/") && !next.startsWith("//") && !next.startsWith("/\\") ? next : "/analyses";
}
