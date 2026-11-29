import type { NextConfig } from "next";

// Baked in at build time (standalone output). Docker passes http://api:8000.
const API = process.env.API_INTERNAL_URL ?? "http://127.0.0.1:8000";
const dev = process.env.NODE_ENV !== "production";

// shortcut: 'unsafe-inline' scripts because Next injects inline bootstrap scripts; a nonce-based CSP
// needs per-request rendering. Revisit in the Phase 6 security pass.
const csp = [
  "default-src 'self'",
  `script-src 'self' 'unsafe-inline'${dev ? " 'unsafe-eval'" : ""}`,
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data:",
  "font-src 'self'",
  "connect-src 'self'",
  "object-src 'none'",
  "base-uri 'self'",
  "form-action 'self'",
  "frame-ancestors 'none'",
].join("; ");

const nextConfig: NextConfig = {
  output: "standalone",
  poweredByHeader: false,
  async rewrites() {
    return [
      { source: "/api/health", destination: `${API}/healthz` },
      { source: "/api/:path*", destination: `${API}/api/:path*` },
    ];
  },
  async headers() {
    return [
      {
        // API responses carry their own headers from FastAPI
        source: "/((?!api/).*)",
        headers: [
          { key: "Content-Security-Policy", value: csp },
          { key: "X-Content-Type-Options", value: "nosniff" },
          { key: "Referrer-Policy", value: "no-referrer" },
          { key: "X-Frame-Options", value: "DENY" },
          { key: "Cross-Origin-Opener-Policy", value: "same-origin" },
          { key: "Permissions-Policy", value: "camera=(), microphone=(), geolocation=(), payment=()" },
        ],
      },
    ];
  },
};

export default nextConfig;
