import type { Metadata, Viewport } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: {
    default: "ZeroTrustGate — Zero-Trust API Security Gateway",
    template: "%s | ZeroTrustGate",
  },
  description:
    "Enterprise zero-trust API gateway with mTLS, JWT fingerprinting, IP reputation scoring, behavioral analytics, honeypot traps, and AI-powered threat attribution.",
  keywords: ["zero trust", "api gateway", "mtls", "security", "jwt", "honeypot", "threat detection"],
  authors: [{ name: "ZeroTrustGate" }],
  robots: "noindex, nofollow",
};

export const viewport: Viewport = {
  width: "device-width",
  initialScale: 1,
  themeColor: "#030712",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" className="dark">
      <head>
        <link rel="preconnect" href="https://fonts.googleapis.com" />
        <link rel="preconnect" href="https://fonts.gstatic.com" crossOrigin="anonymous" />
      </head>
      <body className="min-h-screen bg-surface antialiased bg-scan-lines">
        {children}
      </body>
    </html>
  );
}
