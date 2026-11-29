import { NextResponse, type NextRequest } from "next/server";

const PUBLIC = new Set(["/login", "/register"]);

// Cheap gate only: the cookie's presence is checked here, the API validates it on every call.
export function middleware(req: NextRequest) {
  const { pathname, search } = req.nextUrl;
  if (PUBLIC.has(pathname) || pathname.startsWith("/legal/") || req.cookies.has("pg_session")) return NextResponse.next();
  const url = new URL("/login", req.url);
  if (pathname !== "/") url.searchParams.set("next", pathname + search);
  return NextResponse.redirect(url);
}

export const config = {
  matcher: ["/((?!api/|_next/static|_next/image|favicon.ico).*)"],
};
