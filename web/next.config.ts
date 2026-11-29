import type { NextConfig } from "next";

// Baked in at build time (standalone output). Docker passes http://api:8000.
const API = process.env.API_INTERNAL_URL ?? "http://127.0.0.1:8000";
const nextConfig: NextConfig = {
  output: "standalone",
  poweredByHeader: false,
  // a public check with live lookups and a Claude verdict can take longer than the 30 s default
  experimental: { proxyTimeout: 120_000 },
  async rewrites() {
    return [
      { source: "/api/health", destination: `${API}/healthz` },
      { source: "/api/:path*", destination: `${API}/api/:path*` },
    ];
  },
  async headers() {
    return [
      {
        // API responses carry their own headers from FastAPI; the CSP (with a per-request nonce) is set in middleware.ts
        source: "/((?!api/).*)",
        headers: [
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
