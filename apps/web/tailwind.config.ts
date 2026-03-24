import type { Config } from "tailwindcss";

const config: Config = {
  darkMode: "class",
  content: [
    "./src/pages/**/*.{js,ts,jsx,tsx,mdx}",
    "./src/components/**/*.{js,ts,jsx,tsx,mdx}",
    "./src/app/**/*.{js,ts,jsx,tsx,mdx}",
  ],
  theme: {
    extend: {
      colors: {
        // ZeroTrustGate Design System
        // Philosophy: Red = untrusted/dangerous, Emerald = verified/safe, Amber = suspicious/warning
        danger: {
          50:  "#fff1f2",
          100: "#ffe4e6",
          200: "#fecdd3",
          300: "#fda4af",
          400: "#fb7185",
          500: "#f43f5e",
          600: "#e11d48",
          700: "#be123c",
          800: "#9f1239",
          900: "#881337",
          DEFAULT: "#dc2626", // ← Crimson primary — UNTRUSTED
        },
        verified: {
          400: "#34d399",
          500: "#10b981", // ← Emerald — VERIFIED/SAFE
          600: "#059669",
          700: "#047857",
        },
        suspicious: {
          400: "#fbbf24",
          500: "#f59e0b", // ← Amber — SUSPICIOUS/WARNING
          600: "#d97706",
        },
        surface: {
          DEFAULT: "#030712", // ← Near-black SOC console background
          950: "#030712",
          900: "#0a0f1a",
          800: "#111827",
          700: "#1f2937",
          600: "#374151",
          500: "#4b5563",
          400: "#6b7280",
          300: "#9ca3af",
          200: "#d1d5db",
          100: "#f3f4f6",
        },
      },
      fontFamily: {
        sans: ["Inter", "system-ui", "-apple-system", "sans-serif"],
        mono: ["JetBrains Mono", "Fira Code", "Cascadia Code", "monospace"],
      },
      backgroundImage: {
        "gradient-danger": "linear-gradient(135deg, #dc2626 0%, #9f1239 100%)",
        "gradient-verified": "linear-gradient(135deg, #059669 0%, #047857 100%)",
        "scan-line": "repeating-linear-gradient(0deg, transparent, transparent 2px, rgba(220,38,38,0.03) 2px, rgba(220,38,38,0.03) 4px)",
      },
      animation: {
        "pulse-danger": "pulse 1s cubic-bezier(0.4, 0, 0.6, 1) infinite",
        "scan": "scan 3s linear infinite",
      },
    },
  },
  plugins: [],
};

export default config;
