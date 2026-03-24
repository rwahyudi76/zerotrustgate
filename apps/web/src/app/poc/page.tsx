"use client";

/**
 * ZeroTrustGate — POC Design System
 *
 * This page is the living design reference for the ZeroTrustGate UI.
 * It establishes the visual identity, component library, and interaction patterns
 * that will be used throughout the final application.
 *
 * Design Pillars:
 *   - SOC Console Aesthetic: Near-black background, crimson danger signals
 *   - Semantic color coding: Red=untrusted, Emerald=verified, Amber=suspicious
 *   - Typography: Inter (UI) + JetBrains Mono (data/code)
 *   - Zero animations except for security state transitions
 */

import { useState } from "react";

// ── Icons (inline SVGs — no extra deps) ──────────────────────────

function IconShield({ className = "" }: { className?: string }) {
  return (
    <svg className={className} fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={1.5}>
      <path strokeLinecap="round" strokeLinejoin="round" d="M9 12.75L11.25 15 15 9.75m-3-7.036A11.959 11.959 0 013.598 6 11.99 11.99 0 003 9.749c0 5.592 3.824 10.29 9 11.623 5.176-1.332 9-6.03 9-11.622 0-1.31-.21-2.571-.598-3.751h-.152c-3.196 0-6.1-1.248-8.25-3.285z" />
    </svg>
  );
}

function IconBan({ className = "" }: { className?: string }) {
  return (
    <svg className={className} fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={1.5}>
      <path strokeLinecap="round" strokeLinejoin="round" d="M18.364 18.364A9 9 0 005.636 5.636m12.728 12.728A9 9 0 015.636 5.636m12.728 12.728L5.636 5.636" />
    </svg>
  );
}

function IconCheck({ className = "" }: { className?: string }) {
  return (
    <svg className={className} fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={2}>
      <path strokeLinecap="round" strokeLinejoin="round" d="M4.5 12.75l6 6 9-13.5" />
    </svg>
  );
}

function IconWarning({ className = "" }: { className?: string }) {
  return (
    <svg className={className} fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={1.5}>
      <path strokeLinecap="round" strokeLinejoin="round" d="M12 9v3.75m-9.303 3.376c-.866 1.5.217 3.374 1.948 3.374h14.71c1.73 0 2.813-1.874 1.948-3.374L13.949 3.378c-.866-1.5-3.032-1.5-3.898 0L2.697 16.126zM12 15.75h.007v.008H12v-.008z" />
    </svg>
  );
}

function IconKey({ className = "" }: { className?: string }) {
  return (
    <svg className={className} fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={1.5}>
      <path strokeLinecap="round" strokeLinejoin="round" d="M15.75 5.25a3 3 0 013 3m3 0a6 6 0 01-7.029 5.912c-.563-.097-1.159.026-1.563.43L10.5 17.25H8.25v2.25H6v2.25H2.25v-2.818c0-.597.237-1.17.659-1.591l6.499-6.499c.404-.404.527-1 .43-1.563A6 6 0 1121.75 8.25z" />
    </svg>
  );
}

function IconGlobe({ className = "" }: { className?: string }) {
  return (
    <svg className={className} fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={1.5}>
      <path strokeLinecap="round" strokeLinejoin="round" d="M12 21a9.004 9.004 0 008.716-6.747M12 21a9.004 9.004 0 01-8.716-6.747M12 21c2.485 0 4.5-4.03 4.5-9S14.485 3 12 3m0 18c-2.485 0-4.5-4.03-4.5-9S9.515 3 12 3m0 0a8.997 8.997 0 017.843 4.582M12 3a8.997 8.997 0 00-7.843 4.582m15.686 0A11.953 11.953 0 0112 10.5c-2.998 0-5.74-1.1-7.843-2.918m15.686 0A8.959 8.959 0 0121 12c0 .778-.099 1.533-.284 2.253m0 0A17.919 17.919 0 0112 16.5c-3.162 0-6.133-.815-8.716-2.247m0 0A9.015 9.015 0 013 12c0-1.605.42-3.113 1.157-4.418" />
    </svg>
  );
}

function IconCert({ className = "" }: { className?: string }) {
  return (
    <svg className={className} fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={1.5}>
      <path strokeLinecap="round" strokeLinejoin="round" d="M11.35 3.836c-.065.21-.1.433-.1.664 0 .414.336.75.75.75h4.5a.75.75 0 00.75-.75 2.25 2.25 0 00-.1-.664m-5.8 0A2.251 2.251 0 0113.5 2.25H15c1.012 0 1.867.668 2.15 1.586m-5.8 0c-.376.023-.75.05-1.124.08C9.095 4.01 8.25 4.973 8.25 6.108V8.25m8.9-4.414c.376.023.75.05 1.124.08 1.131.094 1.976 1.057 1.976 2.192V16.5A2.25 2.25 0 0118 18.75h-2.25m-7.5-10.5H4.875c-.621 0-1.125.504-1.125 1.125v11.25c0 .621.504 1.125 1.125 1.125h9.75c.621 0 1.125-.504 1.125-1.125V18.75m-7.5-10.5h6.375c.621 0 1.125.504 1.125 1.125v9.375m-8.25-3l1.5 1.5 3-3.75" />
    </svg>
  );
}

function IconHoneypot({ className = "" }: { className?: string }) {
  return (
    <svg className={className} fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={1.5}>
      <path strokeLinecap="round" strokeLinejoin="round" d="M12 9v3.75m9-.75a9 9 0 11-18 0 9 9 0 0118 0zm-9 3.75h.008v.008H12v-.008z" />
    </svg>
  );
}

function IconActivity({ className = "" }: { className?: string }) {
  return (
    <svg className={className} fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={1.5}>
      <path strokeLinecap="round" strokeLinejoin="round" d="M3.75 13.5l10.5-11.25L12 10.5h8.25L9.75 21.75 12 13.5H3.75z" />
    </svg>
  );
}

function IconLock({ className = "" }: { className?: string }) {
  return (
    <svg className={className} fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={1.5}>
      <path strokeLinecap="round" strokeLinejoin="round" d="M16.5 10.5V6.75a4.5 4.5 0 10-9 0v3.75m-.75 11.25h10.5a2.25 2.25 0 002.25-2.25v-6.75a2.25 2.25 0 00-2.25-2.25H6.75a2.25 2.25 0 00-2.25 2.25v6.75a2.25 2.25 0 002.25 2.25z" />
    </svg>
  );
}

// ── Section Header ───────────────────────────────────────────────

function SectionHeader({ title, desc }: { title: string; desc: string }) {
  return (
    <div className="mb-8">
      <h2 className="text-xl font-bold text-white mb-1">{title}</h2>
      <p className="text-sm text-surface-400">{desc}</p>
    </div>
  );
}

// ── Color Swatch ─────────────────────────────────────────────────

function Swatch({
  hex,
  name,
  label,
  textClass = "text-white",
}: {
  hex: string;
  name: string;
  label: string;
  textClass?: string;
}) {
  return (
    <div className="flex flex-col gap-1.5">
      <div
        className="h-16 w-full rounded-xl border border-white/5 shadow-sm"
        style={{ background: hex }}
      />
      <p className={`text-xs font-semibold ${textClass}`}>{name}</p>
      <p className="font-mono text-xs text-surface-500">{hex}</p>
      <p className="text-xs text-surface-500">{label}</p>
    </div>
  );
}

// ── Sidebar Nav Preview ──────────────────────────────────────────

const NAV_ITEMS = [
  { icon: IconActivity,   label: "Threat Dashboard",    active: true  },
  { icon: IconShield,     label: "Security Events",     active: false },
  { icon: IconBan,        label: "IP Reputation",        active: false },
  { icon: IconGlobe,      label: "Geo Blocking",         active: false },
  { icon: IconCert,       label: "Certificates (mTLS)",  active: false },
  { icon: IconKey,        label: "Signing Keys",         active: false },
  { icon: IconHoneypot,   label: "Honeypot Traps",       active: false },
  { icon: IconLock,       label: "Policy Engine",        active: false },
];

function SidebarPreview() {
  return (
    <aside className="w-56 bg-surface-900 border-r border-surface-700 rounded-xl p-3 flex flex-col gap-1">
      {/* Logo */}
      <div className="flex items-center gap-2.5 px-2 py-3 mb-2">
        <div className="w-7 h-7 rounded-lg bg-danger flex items-center justify-center glow-danger">
          <IconShield className="w-4 h-4 text-white" />
        </div>
        <div>
          <p className="text-xs font-bold text-white leading-tight">ZeroTrustGate</p>
          <p className="text-[10px] text-surface-500 font-mono">v1.0.0 · PROD</p>
        </div>
      </div>

      <p className="text-[10px] font-semibold uppercase tracking-widest text-surface-600 px-3 mb-1">
        Monitoring
      </p>
      {NAV_ITEMS.slice(0, 3).map((item) => (
        <a
          key={item.label}
          className={item.active ? "nav-item-active" : "nav-item"}
          href="#"
          onClick={(e) => e.preventDefault()}
        >
          <item.icon className="w-4 h-4 shrink-0" />
          <span>{item.label}</span>
        </a>
      ))}

      <p className="text-[10px] font-semibold uppercase tracking-widest text-surface-600 px-3 mt-3 mb-1">
        Configuration
      </p>
      {NAV_ITEMS.slice(3).map((item) => (
        <a
          key={item.label}
          className="nav-item"
          href="#"
          onClick={(e) => e.preventDefault()}
        >
          <item.icon className="w-4 h-4 shrink-0" />
          <span>{item.label}</span>
        </a>
      ))}

      {/* Status bar */}
      <div className="mt-auto pt-4 px-2">
        <div className="rounded-lg border border-verified-700/40 bg-verified-700/10 p-2.5 flex items-center gap-2">
          <span className="relative flex h-2 w-2">
            <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-verified-400 opacity-75" />
            <span className="relative inline-flex rounded-full h-2 w-2 bg-verified-500" />
          </span>
          <div>
            <p className="text-xs font-semibold text-verified-400">All Systems Safe</p>
            <p className="text-[10px] text-surface-500 font-mono">TLS 1.3 · 8 layers active</p>
          </div>
        </div>
      </div>
    </aside>
  );
}

// ── Layer Pipeline ───────────────────────────────────────────────

const LAYERS = [
  { id: 1, name: "mTLS",        desc: "Mutual TLS 1.3 + cert validation",        state: "pass"    },
  { id: 2, name: "IP Reputation", desc: "AbuseIPDB + ASN + datacenter scoring",  state: "pass"    },
  { id: 3, name: "Geo Block",   desc: "Country / VPN / Tor / Proxy detection",   state: "warn"    },
  { id: 4, name: "JWT",         desc: "Token fingerprint + theft detection",      state: "pass"    },
  { id: 5, name: "Signing",     desc: "HMAC-SHA256 request signing + nonce",      state: "pass"    },
  { id: 6, name: "Honeypot",    desc: "Path traps, tarpit, canary tokens",        state: "block"   },
  { id: 7, name: "Policy",      desc: "RBAC / ABAC OPA engine",                  state: "neutral" },
  { id: 8, name: "Rate Limit",  desc: "Adaptive per-IP / per-workspace limiting", state: "neutral" },
];

function LayerPipeline() {
  return (
    <div className="space-y-2">
      {LAYERS.map((layer, idx) => {
        const stateClass =
          layer.state === "pass"    ? "border-verified-700/50 bg-verified-700/10" :
          layer.state === "warn"    ? "border-suspicious-600/50 bg-suspicious-600/10" :
          layer.state === "block"   ? "border-danger-700/50 bg-danger-900/20" :
                                      "border-surface-700/60 bg-surface-800/50";

        const dotColor =
          layer.state === "pass"  ? "bg-verified-500" :
          layer.state === "warn"  ? "bg-suspicious-500" :
          layer.state === "block" ? "bg-danger-500" :
                                    "bg-surface-500";

        const stateLabel =
          layer.state === "pass"  ? "PASS" :
          layer.state === "warn"  ? "WARN" :
          layer.state === "block" ? "BLOCKED" :
                                    "PENDING";

        const stateLabelColor =
          layer.state === "pass"  ? "text-verified-400" :
          layer.state === "warn"  ? "text-suspicious-400" :
          layer.state === "block" ? "text-danger-400" :
                                    "text-surface-500";

        return (
          <div
            key={layer.id}
            className={`flex items-center gap-3 rounded-lg border px-4 py-3 transition-colors ${stateClass}`}
          >
            <span className={`w-5 h-5 rounded-full ${dotColor} flex items-center justify-center shrink-0 text-[10px] font-bold text-white`}>
              {idx + 1}
            </span>
            <div className="flex-1 min-w-0">
              <p className="text-sm font-semibold text-white truncate">{layer.name}</p>
              <p className="text-xs text-surface-400 truncate">{layer.desc}</p>
            </div>
            <span className={`text-xs font-mono font-bold shrink-0 ${stateLabelColor}`}>
              {stateLabel}
            </span>
            {layer.state === "block" && (
              <IconBan className="w-4 h-4 text-danger-500 shrink-0" />
            )}
            {layer.state === "pass" && (
              <IconCheck className="w-4 h-4 text-verified-500 shrink-0" />
            )}
            {layer.state === "warn" && (
              <IconWarning className="w-4 h-4 text-suspicious-500 shrink-0" />
            )}
          </div>
        );
      })}
    </div>
  );
}

// ── Security Event Cards ─────────────────────────────────────────

const EVENTS = [
  {
    id: "evt-001",
    type: "JWT Token Theft Detected",
    ip: "185.220.101.47",
    country: "NL",
    layer: "jwt",
    severity: "critical",
    ts: "2025-06-14 08:42:31 UTC",
    detail: "Fingerprint mismatch — token presented from unexpected context",
  },
  {
    id: "evt-002",
    type: "Honeypot Hit — /wp-admin",
    ip: "45.155.205.233",
    country: "RU",
    layer: "honeypot",
    severity: "high",
    ts: "2025-06-14 08:41:17 UTC",
    detail: "Automated scanner probing WordPress admin path — auto-banned 24h",
  },
  {
    id: "evt-003",
    type: "IP Reputation Block",
    ip: "192.168.1.200",
    country: "US",
    layer: "reputation",
    severity: "medium",
    ts: "2025-06-14 08:40:55 UTC",
    detail: "AbuseIPDB score 89/100 — exceeds workspace threshold of 70",
  },
];

function EventCard({ ev }: { ev: typeof EVENTS[0] }) {
  const sevClass =
    ev.severity === "critical" ? "badge-blocked" :
    ev.severity === "high"     ? "badge-blocked" :
    ev.severity === "medium"   ? "badge-suspicious" :
                                 "badge-info";

  const sevLabel = ev.severity.toUpperCase();

  return (
    <div className="card-danger">
      <div className="flex items-start justify-between gap-2 mb-2">
        <div className="flex items-center gap-2 min-w-0">
          <IconBan className="w-4 h-4 text-danger-400 shrink-0" />
          <p className="text-sm font-semibold text-white truncate">{ev.type}</p>
        </div>
        <span className={sevClass}>{sevLabel}</span>
      </div>
      <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-surface-400 mb-2">
        <span className="font-mono">{ev.ip}</span>
        <span>·</span>
        <span>{ev.country}</span>
        <span>·</span>
        <span className="badge-neutral">{ev.layer}</span>
        <span>·</span>
        <span className="font-mono">{ev.ts}</span>
      </div>
      <p className="text-xs text-surface-300">{ev.detail}</p>
    </div>
  );
}

// ── IP Reputation Gauge ──────────────────────────────────────────

function ReputationGauge({ score }: { score: number }) {
  const color =
    score >= 70 ? "#dc2626" :
    score >= 40 ? "#f59e0b" :
                  "#10b981";

  const label =
    score >= 70 ? "MALICIOUS" :
    score >= 40 ? "SUSPICIOUS" :
                  "CLEAN";

  const pct = score;

  return (
    <div className="card flex flex-col items-center gap-4 py-6">
      {/* Circular gauge via SVG */}
      <div className="relative w-28 h-28">
        <svg viewBox="0 0 36 36" className="w-full h-full -rotate-90">
          <circle cx="18" cy="18" r="15.9" fill="none" stroke="#1f2937" strokeWidth="2.5" />
          <circle
            cx="18" cy="18" r="15.9" fill="none"
            stroke={color}
            strokeWidth="2.5"
            strokeDasharray={`${pct} ${100 - pct}`}
            strokeLinecap="round"
            style={{ transition: "stroke-dasharray 0.8s ease" }}
          />
        </svg>
        <div className="absolute inset-0 flex flex-col items-center justify-center">
          <span className="text-2xl font-bold text-white tabular-nums">{score}</span>
          <span className="text-[10px] text-surface-400">/ 100</span>
        </div>
      </div>
      <div className="text-center">
        <p className="text-sm font-bold" style={{ color }}>{label}</p>
        <p className="text-xs text-surface-400 mt-0.5">IP Reputation Score</p>
      </div>
      <div className="w-full space-y-1.5 text-xs">
        <div className="flex justify-between">
          <span className="text-surface-400">AbuseIPDB Reports</span>
          <span className="font-mono text-danger-400">47</span>
        </div>
        <div className="flex justify-between">
          <span className="text-surface-400">ISP / ASN</span>
          <span className="font-mono text-surface-300">AS209588 Flyservers</span>
        </div>
        <div className="flex justify-between">
          <span className="text-surface-400">Datacenter IP</span>
          <span className="font-mono text-suspicious-400">YES</span>
        </div>
        <div className="flex justify-between">
          <span className="text-surface-400">Tor Exit Node</span>
          <span className="font-mono text-danger-400">YES</span>
        </div>
      </div>
    </div>
  );
}

// ── Certificate Card ─────────────────────────────────────────────

function CertCard() {
  return (
    <div className="card-verified">
      <div className="flex items-start justify-between mb-3">
        <div className="flex items-center gap-2">
          <div className="w-8 h-8 rounded-lg bg-verified-700/30 flex items-center justify-center">
            <IconCert className="w-4 h-4 text-verified-400" />
          </div>
          <div>
            <p className="text-sm font-bold text-white">client-service-a</p>
            <p className="text-xs text-surface-400 font-mono">Workspace: prod-api</p>
          </div>
        </div>
        <span className="badge-safe">VALID</span>
      </div>
      <div className="space-y-1.5 text-xs">
        <div className="flex justify-between">
          <span className="text-surface-400">Fingerprint (SHA-256)</span>
          <span className="font-mono text-surface-300 truncate ml-2">2A:F8:C9:4D...</span>
        </div>
        <div className="flex justify-between">
          <span className="text-surface-400">Issued</span>
          <span className="font-mono text-surface-300">2025-01-01</span>
        </div>
        <div className="flex justify-between">
          <span className="text-surface-400">Expires</span>
          <span className="font-mono text-verified-400">2026-01-01 (201d)</span>
        </div>
        <div className="flex justify-between">
          <span className="text-surface-400">Key Algorithm</span>
          <span className="font-mono text-surface-300">ECDSA P-384</span>
        </div>
        <div className="flex justify-between">
          <span className="text-surface-400">OCSP Status</span>
          <span className="font-mono text-verified-400">GOOD</span>
        </div>
      </div>
    </div>
  );
}

// ── Metric Cards ─────────────────────────────────────────────────

const METRICS = [
  { label: "Requests / min",   value: "12,847",  delta: "+3.2%",   color: "text-white"         },
  { label: "Threats Blocked",  value: "1,204",   delta: "+18.7%",  color: "text-danger-400"    },
  { label: "Verified Pass",    value: "11,643",  delta: "+1.1%",   color: "text-verified-400"  },
  { label: "Honeypot Hits",    value: "89",      delta: "+22",     color: "text-suspicious-400" },
];

function MetricCards() {
  return (
    <div className="grid grid-cols-2 gap-3">
      {METRICS.map((m) => (
        <div key={m.label} className="card">
          <p className="metric-label mb-2">{m.label}</p>
          <p className={`metric-value ${m.color}`}>{m.value}</p>
          <p className="text-xs text-surface-500 mt-1">{m.delta} last hour</p>
        </div>
      ))}
    </div>
  );
}

// ── Terminal Block ───────────────────────────────────────────────

function TerminalBlock() {
  return (
    <div className="terminal">
      <span className="terminal-line">
        <span className="terminal-prompt">$ </span>
        <span className="text-surface-300">curl -X POST https://gateway.example.com/api/users \</span>
      </span>
      <span className="terminal-line pl-4 text-surface-400">
        --cert ./certs/client.crt --key ./certs/client.key \
      </span>
      <span className="terminal-line pl-4 text-surface-400">
        -H &quot;Authorization: Bearer eyJhbGciOiJSUzI1NiJ9...&quot; \
      </span>
      <span className="terminal-line pl-4 text-surface-400">
        -H &quot;X-Request-Signature: sha256=a3f8c0...&quot; \
      </span>
      <span className="terminal-line pl-4 text-surface-400">
        -H &quot;X-Nonce: d7e9f2a1-...&quot; \
      </span>
      <span className="terminal-line pl-4 text-surface-400 mb-2">
        -H &quot;X-Timestamp: 1718351234&quot;
      </span>
      <span className="terminal-line">
        <span className="text-surface-500"># Response — all 8 layers passed in 2.4ms</span>
      </span>
      <span className="terminal-line text-verified-400">
        &#123; &quot;status&quot;: &quot;VERIFIED&quot;, &quot;layers&quot;: 8, &quot;latency_ms&quot;: 2.4 &#125;
      </span>
    </div>
  );
}

// ── Honeypot Stats ───────────────────────────────────────────────

function HoneypotStats() {
  const traps = [
    { path: "/.env",         hits: 847,   bans: 821  },
    { path: "/wp-admin",     hits: 634,   bans: 601  },
    { path: "/.git/config",  hits: 511,   bans: 490  },
    { path: "/actuator",     hits: 278,   bans: 263  },
    { path: "/phpmyadmin",   hits: 203,   bans: 198  },
  ];

  return (
    <div className="overflow-x-auto rounded-xl border border-surface-700">
      <table className="w-full text-sm">
        <thead className="border-b border-surface-700 bg-surface-800/50">
          <tr>
            <th className="table-header text-left">Trap Path</th>
            <th className="table-header text-right">Hits (24h)</th>
            <th className="table-header text-right">Auto-Bans</th>
            <th className="table-header text-right">Ban Rate</th>
          </tr>
        </thead>
        <tbody>
          {traps.map((t, i) => (
            <tr key={t.path} className={`table-row-hover border-b border-surface-800 last:border-0 ${i % 2 === 0 ? "" : "bg-surface-900/40"}`}>
              <td className="table-cell">
                <span className="font-mono text-danger-400">{t.path}</span>
              </td>
              <td className="table-cell text-right tabular-nums">{t.hits.toLocaleString()}</td>
              <td className="table-cell text-right tabular-nums text-suspicious-400">{t.bans.toLocaleString()}</td>
              <td className="table-cell text-right tabular-nums text-verified-400">
                {Math.round((t.bans / t.hits) * 100)}%
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

// ── Form Inputs Preview ──────────────────────────────────────────

function FormPreview() {
  const [show, setShow] = useState(false);
  return (
    <div className="card space-y-4">
      <div>
        <label className="input-label">Workspace Name</label>
        <input className="input" placeholder="my-production-workspace" defaultValue="" />
      </div>
      <div>
        <label className="input-label">IP Reputation Threshold</label>
        <input className="input" type="number" placeholder="70" defaultValue="70" />
        <p className="text-xs text-surface-500 mt-1">Block IPs scoring above this value (0–100)</p>
      </div>
      <div>
        <label className="input-label">HMAC Signing Secret</label>
        <div className="relative">
          <input
            className="input pr-16"
            type={show ? "text" : "password"}
            placeholder="32-byte random secret"
          />
          <button
            className="absolute right-3 top-1/2 -translate-y-1/2 text-xs text-surface-400 hover:text-white transition-colors"
            onClick={() => setShow(!show)}
            type="button"
          >
            {show ? "HIDE" : "SHOW"}
          </button>
        </div>
      </div>
      <div>
        <label className="input-label">Blocked Countries (ISO 3166-1)</label>
        <input className="input" placeholder="RU, KP, IR, CN (comma-separated)" />
      </div>
      <div className="flex gap-2 pt-2">
        <button className="btn-danger flex-1">Save Configuration</button>
        <button className="btn-ghost">Reset</button>
      </div>
    </div>
  );
}

// ── Main POC Page ────────────────────────────────────────────────

export default function POCPage() {
  return (
    <div className="min-h-screen bg-surface-950">

      {/* Header */}
      <header className="sticky top-0 z-50 border-b border-surface-700/60 bg-surface-950/90 backdrop-blur-md">
        <div className="max-w-screen-2xl mx-auto px-6 h-14 flex items-center justify-between">
          <div className="flex items-center gap-3">
            <div className="w-7 h-7 rounded-lg bg-danger flex items-center justify-center glow-danger">
              <IconShield className="w-4 h-4 text-white" />
            </div>
            <div className="flex items-center gap-2">
              <span className="font-bold text-white text-sm">ZeroTrustGate</span>
              <span className="text-surface-600">·</span>
              <span className="text-surface-400 text-sm">Design System POC</span>
            </div>
          </div>
          <div className="flex items-center gap-3">
            <span className="badge-safe animate-pulse">LIVE DESIGN SYSTEM</span>
            <span className="text-xs font-mono text-surface-500">v1.0.0</span>
          </div>
        </div>
      </header>

      <div className="max-w-screen-2xl mx-auto px-6 py-10 space-y-20">

        {/* ── Hero ── */}
        <section>
          <div className="text-center max-w-3xl mx-auto py-10">
            <div className="inline-flex items-center gap-2 rounded-full border border-danger-800/60 bg-danger-900/20 px-4 py-1.5 mb-6">
              <span className="w-1.5 h-1.5 rounded-full bg-danger-500 animate-pulse" />
              <span className="text-xs font-medium text-danger-400 uppercase tracking-widest">Zero-Trust Security Gateway</span>
            </div>
            <h1 className="text-5xl font-black tracking-tight text-gradient-danger mb-4">
              Never Trust. Always Verify.
            </h1>
            <p className="text-lg text-surface-400 leading-relaxed mb-8">
              Every API request passes through 8 validation layers. Mutual TLS, JWT fingerprinting,
              IP reputation scoring, geo-blocking, behavioral analytics, and AI-powered threat attribution.
            </p>
            <div className="flex items-center justify-center gap-3">
              <button className="btn-danger btn-lg glow-danger">
                <IconShield className="w-5 h-5" />
                View Dashboard
              </button>
              <button className="btn-ghost btn-lg">
                <IconCert className="w-5 h-5" />
                Issue Certificate
              </button>
            </div>
          </div>
        </section>

        {/* ── 1. Color Palette ── */}
        <section>
          <SectionHeader
            title="1. Color Palette"
            desc="Semantic threat-level colors form the core of the ZeroTrustGate design language. Every color carries meaning."
          />
          <div className="grid grid-cols-2 sm:grid-cols-3 md:grid-cols-4 lg:grid-cols-6 gap-4">
            <Swatch hex="#dc2626" name="Danger (Primary)" label="Untrusted / Blocked" />
            <Swatch hex="#9f1239" name="Danger 800" label="Hover / Deep red" />
            <Swatch hex="#fda4af" name="Danger 300" label="Soft alert text" textClass="text-gray-800" />
            <Swatch hex="#10b981" name="Verified" label="Safe / Passed" />
            <Swatch hex="#047857" name="Verified 700" label="Hover verified" />
            <Swatch hex="#f59e0b" name="Suspicious" label="Warning / Unknown" textClass="text-gray-800" />
            <Swatch hex="#030712" name="Surface 950" label="SOC Console BG" />
            <Swatch hex="#0a0f1a" name="Surface 900" label="Card background" />
            <Swatch hex="#111827" name="Surface 800" label="Input / hover" />
            <Swatch hex="#1f2937" name="Surface 700" label="Border default" />
            <Swatch hex="#4b5563" name="Surface 500" label="Muted icon" />
            <Swatch hex="#9ca3af" name="Surface 300" label="Secondary text" textClass="text-gray-800" />
          </div>
        </section>

        {/* ── 2. Typography ── */}
        <section>
          <SectionHeader
            title="2. Typography"
            desc="Inter for UI clarity. JetBrains Mono for all data, IPs, hashes, and code — precision-critical content."
          />
          <div className="grid md:grid-cols-2 gap-6">
            <div className="card space-y-4">
              <p className="metric-label">Inter (UI Font)</p>
              <p className="text-4xl font-black text-white">Security Dashboard</p>
              <p className="text-2xl font-bold text-surface-200">Threat Intelligence</p>
              <p className="text-xl font-semibold text-surface-300">Zero-Trust Architecture</p>
              <p className="text-base font-medium text-surface-300">Authentication Layer</p>
              <p className="text-sm text-surface-400">
                Every request is untrusted by default. Verification is layered,
                deterministic, and logged immutably for forensic analysis.
              </p>
              <p className="text-xs text-surface-500 uppercase tracking-widest font-semibold">
                Layer Status · Critical Severity · High Priority
              </p>
            </div>
            <div className="card space-y-3">
              <p className="metric-label">JetBrains Mono (Data Font)</p>
              <div className="space-y-2 text-sm font-mono">
                <p className="text-danger-400">185.220.101.47 · TOR EXIT NODE · BLOCKED</p>
                <p className="text-suspicious-400">AS209588 · Flyservers S.A. · DATACENTER</p>
                <p className="text-verified-400">jti:4a7c-e9f2-81b3 · FINGERPRINT MATCH</p>
                <p className="text-surface-300">SHA-256: 2A:F8:C9:4D:7E:11:B2:3C:...</p>
                <p className="text-surface-400">HMAC-SHA256 nonce 7d2f3a · TTL 600s</p>
                <p className="text-surface-500 text-xs mt-4">
                  $ ztg-cli cert issue --workspace prod-api \<br />
                  &nbsp;&nbsp;--cn client-service-a \<br />
                  &nbsp;&nbsp;--algo ecdsa-p384 \<br />
                  &nbsp;&nbsp;--ttl 365d
                </p>
              </div>
            </div>
          </div>
        </section>

        {/* ── 3. Badges ── */}
        <section>
          <SectionHeader
            title="3. Badges & Status Indicators"
            desc="Threat level badges provide instant visual classification of every security event."
          />
          <div className="card flex flex-wrap gap-4 items-center">
            <div className="flex flex-col items-center gap-2">
              <span className="badge-blocked">BLOCKED</span>
              <p className="text-xs text-surface-500">Crimson / Critical</p>
            </div>
            <div className="flex flex-col items-center gap-2">
              <span className="badge-suspicious">SUSPICIOUS</span>
              <p className="text-xs text-surface-500">Amber / Warning</p>
            </div>
            <div className="flex flex-col items-center gap-2">
              <span className="badge-safe">VERIFIED</span>
              <p className="text-xs text-surface-500">Emerald / Safe</p>
            </div>
            <div className="flex flex-col items-center gap-2">
              <span className="badge-info">INFO</span>
              <p className="text-xs text-surface-500">Blue / Neutral</p>
            </div>
            <div className="flex flex-col items-center gap-2">
              <span className="badge-neutral">PENDING</span>
              <p className="text-xs text-surface-500">Gray / Unknown</p>
            </div>
            <div className="flex flex-col items-center gap-2">
              <span className="badge-blocked">P0 CRITICAL</span>
              <p className="text-xs text-surface-500">Severity P0</p>
            </div>
            <div className="flex flex-col items-center gap-2">
              <span className="badge-suspicious">P1 HIGH</span>
              <p className="text-xs text-surface-500">Severity P1</p>
            </div>
            <div className="flex flex-col items-center gap-2">
              <span className="badge-info">mTLS</span>
              <p className="text-xs text-surface-500">Layer tag</p>
            </div>
            <div className="flex flex-col items-center gap-2">
              <div className="flex items-center gap-1.5">
                <span className="relative flex h-2 w-2">
                  <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-verified-400 opacity-75" />
                  <span className="relative inline-flex rounded-full h-2 w-2 bg-verified-500" />
                </span>
                <span className="text-xs font-medium text-verified-400">LIVE</span>
              </div>
              <p className="text-xs text-surface-500">Pulse dot</p>
            </div>
          </div>
        </section>

        {/* ── 4. Buttons ── */}
        <section>
          <SectionHeader
            title="4. Buttons"
            desc="Action-oriented buttons with threat-level color semantics. Destructive actions always use Danger red."
          />
          <div className="card space-y-5">
            <div className="flex flex-wrap gap-3 items-center">
              <button className="btn-danger">
                <IconBan className="w-4 h-4" /> Block IP
              </button>
              <button className="btn-danger-outline">
                <IconWarning className="w-4 h-4" /> Revoke Token
              </button>
              <button className="btn-verified">
                <IconCheck className="w-4 h-4" /> Approve Certificate
              </button>
              <button className="btn-ghost">
                <IconActivity className="w-4 h-4" /> View Events
              </button>
            </div>
            <div className="flex flex-wrap gap-3 items-center">
              <button className="btn-danger btn-sm">Block</button>
              <button className="btn-verified btn-sm">Allow</button>
              <button className="btn-ghost btn-sm">Details</button>
              <button className="btn-danger btn-lg glow-danger">
                <IconShield className="w-5 h-5" /> Emergency Lockdown
              </button>
            </div>
            <div className="flex flex-wrap gap-3">
              <button className="btn-danger" disabled>
                Disabled State
              </button>
              <button className="btn-danger flex items-center gap-2">
                <svg className="w-4 h-4 animate-spin" fill="none" viewBox="0 0 24 24">
                  <circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="4" />
                  <path className="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4z" />
                </svg>
                Banning IP…
              </button>
            </div>
          </div>
        </section>

        {/* ── 5. Metrics ── */}
        <section>
          <SectionHeader
            title="5. Metric Cards"
            desc="Real-time security metrics shown with clear color-coding. Red = threats, green = verified traffic."
          />
          <MetricCards />
        </section>

        {/* ── 6. 8-Layer Pipeline ── */}
        <section>
          <SectionHeader
            title="6. Eight-Layer Security Pipeline"
            desc="Every request passes sequentially through all 8 validation layers. One failure = immediate block."
          />
          <div className="grid lg:grid-cols-2 gap-6">
            <LayerPipeline />
            <div className="space-y-4">
              <TerminalBlock />
              <div className="card">
                <p className="metric-label mb-3">Pipeline Latency Breakdown</p>
                {[
                  { layer: "mTLS handshake",      ms: 0.4  },
                  { layer: "IP Reputation",        ms: 0.3  },
                  { layer: "Geo + VPN check",      ms: 0.6  },
                  { layer: "JWT fingerprint",      ms: 0.5  },
                  { layer: "HMAC Signing",         ms: 0.2  },
                  { layer: "Honeypot match",       ms: 0.1  },
                  { layer: "Policy evaluation",    ms: 0.2  },
                  { layer: "Rate limit check",     ms: 0.1  },
                ].map((item) => (
                  <div key={item.layer} className="flex items-center gap-3 py-1.5">
                    <span className="text-xs text-surface-400 w-40 shrink-0">{item.layer}</span>
                    <div className="flex-1 bg-surface-800 rounded-full h-1.5 overflow-hidden">
                      <div
                        className="h-full rounded-full bg-verified-600"
                        style={{ width: `${(item.ms / 1.0) * 100}%` }}
                      />
                    </div>
                    <span className="text-xs font-mono text-surface-300 w-12 text-right">{item.ms}ms</span>
                  </div>
                ))}
                <div className="border-t border-surface-700 mt-2 pt-2 flex justify-between">
                  <span className="text-xs text-surface-400 font-semibold">Total pipeline latency</span>
                  <span className="text-xs font-mono font-bold text-verified-400">2.4ms</span>
                </div>
              </div>
            </div>
          </div>
        </section>

        {/* ── 7. Security Events ── */}
        <section>
          <SectionHeader
            title="7. Security Event Feed"
            desc="Real-time SOC event stream with severity classification, layer attribution, and forensic detail."
          />
          <div className="space-y-3">
            {EVENTS.map((ev) => (
              <EventCard key={ev.id} ev={ev} />
            ))}
          </div>
        </section>

        {/* ── 8. IP Reputation + Certificate ── */}
        <section>
          <SectionHeader
            title="8. IP Reputation & Certificate Inspector"
            desc="Visual tools for security analysts to evaluate threat actors and manage client certificates."
          />
          <div className="grid md:grid-cols-3 gap-6">
            <ReputationGauge score={89} />
            <ReputationGauge score={42} />
            <CertCard />
          </div>
        </section>

        {/* ── 9. Honeypot Stats Table ── */}
        <section>
          <SectionHeader
            title="9. Honeypot Trap Analytics"
            desc="Tracks automated scanner activity across all honeypot paths. High ban rates confirm trap effectiveness."
          />
          <HoneypotStats />
        </section>

        {/* ── 10. Sidebar + Form ── */}
        <section>
          <SectionHeader
            title="10. Navigation & Form Components"
            desc="Sidebar navigation with active state, form inputs with security-focused validation patterns."
          />
          <div className="grid md:grid-cols-2 gap-6">
            <SidebarPreview />
            <FormPreview />
          </div>
        </section>

        {/* ── 11. Terminal API Reference ── */}
        <section>
          <SectionHeader
            title="11. CLI & API Reference Style"
            desc="ZeroTrustGate ships with a CLI for certificate management, policy deployment, and real-time event streaming."
          />
          <div className="grid md:grid-cols-2 gap-4">
            <div className="terminal space-y-1">
              <p><span className="terminal-prompt">$ </span><span className="text-surface-300">ztg-cli workspace create prod-api</span></p>
              <p className="text-verified-400">✓ Workspace &apos;prod-api&apos; created (id: ws_8a2f)</p>
              <p className="mt-2"><span className="terminal-prompt">$ </span><span className="text-surface-300">ztg-cli cert issue --workspace prod-api --cn svc-auth</span></p>
              <p className="text-surface-400">Generating ECDSA P-384 key pair…</p>
              <p className="text-verified-400">✓ Certificate issued — expires 2026-06-14</p>
              <p className="text-surface-500 text-xs">  → certs/svc-auth.crt (saved)</p>
              <p className="text-surface-500 text-xs">  → certs/svc-auth.key (saved)</p>
              <p className="mt-2"><span className="terminal-prompt">$ </span><span className="text-surface-300">ztg-cli events stream --workspace prod-api</span></p>
              <p className="text-surface-400">Connecting to wss://gateway:8443/events…</p>
              <p className="text-danger-400">🚨 [08:42:31] CRITICAL jwt_stolen — 185.220.101.47</p>
              <p className="text-suspicious-400">⚠  [08:43:11] HIGH honeypot_hit — /wp-admin</p>
              <p className="text-verified-400">✓  [08:43:45] INFO cert_issued — svc-payments</p>
            </div>
            <div className="terminal space-y-1">
              <p className="text-surface-500"># Block an IP manually</p>
              <p><span className="terminal-prompt">$ </span><span className="text-surface-300">ztg-cli reputation block 185.220.101.47 --hours 48</span></p>
              <p className="text-verified-400">✓ IP banned for 48h (Redis + DB)</p>
              <p className="mt-2 text-surface-500"># Evaluate request signing</p>
              <p><span className="terminal-prompt">$ </span><span className="text-surface-300">ztg-cli signing verify \</span></p>
              <p className="text-surface-400">  --body request.json \</p>
              <p className="text-surface-400">  --signature sha256=a3f8c0... \</p>
              <p className="text-surface-400">  --key-id sk_prod_01</p>
              <p className="text-verified-400">✓ Signature VALID · nonce unused · timestamp OK</p>
              <p className="mt-2 text-surface-500"># Export audit log</p>
              <p><span className="terminal-prompt">$ </span><span className="text-surface-300">ztg-cli audit export --since 24h --format jsonl</span></p>
              <p className="text-verified-400">✓ Exported 14,832 events → audit-2025-06-14.jsonl</p>
            </div>
          </div>
        </section>

        {/* ── 12. Design Tokens Summary ── */}
        <section>
          <SectionHeader
            title="12. Design Token Reference"
            desc="Complete token reference for implementing consistent UI across all ZeroTrustGate components."
          />
          <div className="grid md:grid-cols-3 gap-4 text-xs font-mono">
            {[
              {
                title: "Colors",
                tokens: [
                  ["danger.DEFAULT",     "#dc2626",  "Primary threat / block"],
                  ["verified.500",       "#10b981",  "Verified / safe pass"],
                  ["suspicious.500",     "#f59e0b",  "Warning / investigate"],
                  ["surface.950",        "#030712",  "SOC console background"],
                  ["surface.900",        "#0a0f1a",  "Card / panel background"],
                  ["surface.700",        "#1f2937",  "Border / divider"],
                  ["surface.400",        "#6b7280",  "Muted / disabled text"],
                ],
              },
              {
                title: "Typography",
                tokens: [
                  ["font-sans",  "Inter",           "All UI labels, text"],
                  ["font-mono",  "JetBrains Mono",  "IPs, hashes, code, data"],
                  ["text-xs",    "12px",            "Labels, badges, meta"],
                  ["text-sm",    "14px",            "Body, table rows"],
                  ["text-base",  "16px",            "Card content, inputs"],
                  ["text-2xl",   "24px",            "Section headings"],
                  ["text-5xl",   "48px",            "Hero / dashboard KPI"],
                ],
              },
              {
                title: "Spacing & Radius",
                tokens: [
                  ["rounded-lg",   "8px",   "Buttons, inputs"],
                  ["rounded-xl",   "12px",  "Cards, panels"],
                  ["rounded-2xl",  "16px",  "Modal dialogs"],
                  ["rounded-full", "9999px","Badges, dots, avatars"],
                  ["p-3",          "12px",  "Compact card padding"],
                  ["p-5",          "20px",  "Standard card padding"],
                  ["gap-3",        "12px",  "Standard item gap"],
                ],
              },
            ].map((section) => (
              <div key={section.title} className="card">
                <p className="metric-label mb-3">{section.title}</p>
                <table className="w-full">
                  <tbody>
                    {section.tokens.map(([token, value, desc]) => (
                      <tr key={token} className="border-b border-surface-800/60 last:border-0">
                        <td className="py-1.5 text-danger-400 pr-2">{token}</td>
                        <td className="py-1.5 text-surface-300 pr-2">{value}</td>
                        <td className="py-1.5 text-surface-500 text-[10px]">{desc}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ))}
          </div>
        </section>

        {/* Footer */}
        <footer className="border-t border-surface-800 pt-8 pb-4 text-center">
          <div className="flex items-center justify-center gap-2 mb-2">
            <div className="w-5 h-5 rounded bg-danger flex items-center justify-center">
              <IconShield className="w-3 h-3 text-white" />
            </div>
            <span className="text-sm font-bold text-white">ZeroTrustGate</span>
          </div>
          <p className="text-xs text-surface-500">
            POC Design System — All colors, typography, and components shown here are the canonical reference for the production application.
          </p>
          <p className="text-xs text-surface-600 mt-1 font-mono">
            surface.950 · crimson #dc2626 · emerald #10b981 · amber #f59e0b · Inter + JetBrains Mono
          </p>
        </footer>

      </div>
    </div>
  );
}
