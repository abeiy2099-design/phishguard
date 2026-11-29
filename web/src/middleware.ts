import { NextResponse, type NextRequest } from "next/server";

const PUBLIC = new Set(["/", "/about", "/demo", "/login", "/register"]);
const dev = process.env.NODE_ENV !== "production";

function contentSecurityPolicy(nonce: string): string {
  return [
    "default-src 'self'",
    // only scripts carrying this request's nonce (and what they load) can run
    `script-src 'self' 'nonce-${nonce}' 'strict-dynamic'${dev ? " 'unsafe-eval'" : ""}`,
    "style-src 'self' 'unsafe-inline'",
    "img-src 'self' data:",
    "font-src 'self'",
    "connect-src 'self'",
    "object-src 'none'",
    "base-uri 'self'",
    "form-action 'self'",
    "frame-ancestors 'none'",
  ].join("; ");
}

// Sign-in gate (cookie presence only; the API validates the session on every call) and per-request CSP nonce.
export function middleware(req: NextRequest) {
  const { pathname, search } = req.nextUrl;
  if (!(PUBLIC.has(pathname) || pathname.startsWith("/legal/") || pathname.startsWith("/demo/") || req.cookies.has("pg_session"))) {
    const url = new URL("/login", req.url);
    url.searchParams.set("next", pathname + search);
    return NextResponse.redirect(url);
  }

  const nonce = btoa(crypto.randomUUID());
  const csp = contentSecurityPolicy(nonce);
  const headers = new Headers(req.headers);
  headers.set("x-nonce", nonce);
  headers.set("Content-Security-Policy", csp); // Next reads the nonce from here and applies it to its scripts
  const res = NextResponse.next({ request: { headers } });
  res.headers.set("Content-Security-Policy", csp);
  return res;
}

export const config = {
  matcher: ["/((?!api/|_next/static|_next/image|favicon.ico|screenshots/).*)"],
};
