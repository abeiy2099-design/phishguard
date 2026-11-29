import type { Metadata } from "next";
import { headers } from "next/headers";
import { Fira_Code, Fira_Sans } from "next/font/google";
import "./globals.css";

const firaSans = Fira_Sans({
  variable: "--font-fira-sans",
  subsets: ["latin"],
  weight: ["400", "500", "600"],
});

const firaCode = Fira_Code({
  variable: "--font-fira-code",
  subsets: ["latin"],
});

export const metadata: Metadata = {
  title: { default: "PhishGuard", template: "%s · PhishGuard" },
  description: "Self-hosted phishing email analysis.",
};

export default async function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  // reading the request makes every page render per request, so each response carries a fresh CSP nonce
  await headers();
  return (
    <html lang="en" className={`dark ${firaSans.variable} ${firaCode.variable}`}>
      <body className="antialiased">{children}</body>
    </html>
  );
}
