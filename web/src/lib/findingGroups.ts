// Copyright © 2026 Gembit Soultan Shirazi. All rights reserved.
//
// This file is part of Ares and is proprietary and confidential. Unauthorized
// copying, modification, distribution, or use of this file, in whole or in
// part, via any medium, is strictly prohibited without the prior written
// permission of the copyright holder.

// Owner-facing grouping of findings. The findings table lists every weakness
// flat; for a non-IT owner that is a lot of similar-sounding rows. These
// categories sort findings into a handful of named buckets, each with a plain
// line saying what it is about, so the shape of the problem is clear at a
// glance. The engine, severities and proofs are untouched — this only decides
// which bucket a finding is shown under.

import {
  IconKey,
  IconUpload,
  IconTerminal2,
  IconForms,
  IconLock,
  IconShieldLock,
  IconAdjustments,
  IconPackage,
  IconMap2,
  IconAlertCircle,
} from "@tabler/icons-react";
import type { ComponentType } from "react";
import type { Tone } from "./labels.ts";

// The icon shape each category carries: enough of a Tabler icon's props to size
// and colour it, without depending on the library's exported prop type.
type IconComponent = ComponentType<{ size?: number | string; stroke?: number | string }>;
import { severityRank, type Severity } from "./findings.ts";
import type { FindingRecord } from "../features/workspace/data.ts";

export interface FindingCategory {
  key: string;
  // The owner-facing name of the bucket.
  name: string;
  // One line: what this bucket is about, in everyday words.
  note: string;
  tone: Tone;
  icon: IconComponent;
}

// A matcher pairs a category with the test it uses to claim a finding. The
// first category whose match returns true wins, so order is from most specific
// to most general, with a catch-all last.
interface Rule extends FindingCategory {
  match: (ctx: MatchContext) => boolean;
}

interface MatchContext {
  module: string;
  technique: string;
  // Title + description + module id, lower-cased, for keyword matching.
  haystack: string;
}

// has returns true when any of the words appears in the finding's text.
function has(ctx: MatchContext, ...words: string[]): boolean {
  return words.some((w) => ctx.haystack.includes(w));
}

// tech returns true when the finding's MITRE technique starts with any prefix.
function tech(ctx: MatchContext, ...prefixes: string[]): boolean {
  return prefixes.some((p) => ctx.technique.startsWith(p));
}

const RULES: Rule[] = [
  {
    key: "secrets",
    name: "Leaked passwords & keys",
    note: "Passwords, API keys or private keys left where an outsider can read them.",
    tone: "bad",
    icon: IconKey,
    match: (c) =>
      tech(c, "T1552") ||
      has(c, "secret", "api key", "apikey", "access key", "token", "credential", "password in", "private key", ".env", "jsleak"),
  },
  {
    key: "fileplant",
    name: "Files an attacker could plant",
    note: "Ways an attacker could put their own file or code onto your server.",
    tone: "bad",
    icon: IconUpload,
    match: (c) =>
      tech(c, "T1505.003", "T1105") ||
      has(c, "upload", "web shell", "webshell", "file write", "arbitrary file", "back door", "backdoor"),
  },
  {
    key: "codeexec",
    name: "Running code or commands",
    note: "Flaws that let an attacker run their own commands on your systems.",
    tone: "bad",
    icon: IconTerminal2,
    match: (c) =>
      tech(c, "T1203", "T1059") ||
      has(c, "remote code", "code execution", "command injection", "command inj", "deserial", "ssti", "template injection", "xxe"),
  },
  {
    key: "inputs",
    name: "Ways in through forms & inputs",
    note: "Inputs that aren't checked, so a crafted request can make the site misbehave.",
    tone: "warn",
    icon: IconForms,
    match: (c) =>
      tech(c, "T1083") ||
      has(c, "xss", "cross-site script", "sql inj", "sqli", "reflect", "open redirect", "ssrf", "traversal", "lfi", "rfi", "injection"),
  },
  {
    key: "auth",
    name: "Weak logins & sessions",
    note: "Login, session and account protections that are too weak to rely on.",
    tone: "warn",
    icon: IconLock,
    match: (c) =>
      tech(c, "T1110", "T1078", "T1087", "T1539") ||
      has(c, "cookie", "session", "login", "auth", "jwt", "mfa", "two-factor", "default credential", "default password", "brute", "password policy"),
  },
  {
    key: "encryption",
    name: "Eavesdropping & encryption",
    note: "Weak or missing encryption that could let traffic be read or changed in transit.",
    tone: "warn",
    icon: IconShieldLock,
    match: (c) =>
      tech(c, "T1557", "T1040") ||
      has(c, "tls", "ssl", "certificate", "cert ", "https", "cipher", "hsts", "man-in-the-middle", "mitm", "encryption"),
  },
  {
    key: "config",
    name: "Exposed settings & services",
    note: "Settings or services left open that make common attacks easier.",
    tone: "warn",
    icon: IconAdjustments,
    match: (c) =>
      tech(c, "T1046") ||
      has(c, "header", "cors", "content security policy", "csp", "clickjack", "directory listing", "exposed", "admin panel", "open port", "misconfig", "cache"),
  },
  {
    key: "outdated",
    name: "Out-of-date or risky software",
    note: "Software with known weaknesses, or version details handed to attackers.",
    tone: "warn",
    icon: IconPackage,
    match: (c) =>
      has(c, "outdated", "out of date", "version", "cve-", "known vuln", "vulnerable component", "xmlrpc", "end of life", "deprecated", "unpatched"),
  },
  {
    key: "recon",
    name: "What we explored",
    note: "The map Ares built and the facts it gathered before testing — for context.",
    tone: "neutral",
    icon: IconMap2,
    match: (c) =>
      tech(c, "T1595", "T1592", "T1046") ||
      has(c, "surfacemap", "attack-surface", "crawl", "recon", "fingerprint", "enumerat", "profile", "discovery"),
  },
];

// The bucket a finding falls into when no rule claims it.
const OTHER: FindingCategory = {
  key: "other",
  name: "Other findings",
  note: "Everything else the tests flagged.",
  tone: "warn",
  icon: IconAlertCircle,
};

// categorize decides which owner-facing bucket a finding belongs to.
export function categorize(f: FindingRecord): FindingCategory {
  const ctx: MatchContext = {
    module: f.module,
    technique: f.finding.technique ?? "",
    haystack: `${f.finding.title} ${f.finding.description ?? ""} ${f.module}`.toLowerCase(),
  };
  for (const rule of RULES) {
    if (rule.match(ctx)) return rule;
  }
  return OTHER;
}

export interface FindingGroup {
  category: FindingCategory;
  findings: FindingRecord[];
  // The rank of the worst finding in the group (lower is worse), for ordering.
  worst: number;
}

// worstSeverity returns the rank of the most serious finding in a list.
function worstSeverity(findings: FindingRecord[]): number {
  return findings.reduce((w, f) => Math.min(w, severityRank(f.finding.severity)), 99);
}

// groupFindings sorts findings into categories, orders each category's findings
// most serious first, and orders the categories by their worst finding — so the
// group holding the scariest issue sits at the top, and "What we explored"
// (usually informational) sinks to the bottom.
export function groupFindings(findings: FindingRecord[]): FindingGroup[] {
  const byKey = new Map<string, FindingGroup>();
  for (const f of findings) {
    const category = categorize(f);
    let g = byKey.get(category.key);
    if (!g) {
      g = { category, findings: [], worst: 99 };
      byKey.set(category.key, g);
    }
    g.findings.push(f);
  }
  const groups = [...byKey.values()];
  for (const g of groups) {
    g.findings.sort(
      (a, b) =>
        severityRank(a.finding.severity) - severityRank(b.finding.severity) ||
        b.foundAt.localeCompare(a.foundAt),
    );
    g.worst = worstSeverity(g.findings);
  }
  // Recon always sits last; otherwise the worst finding decides.
  return groups.sort((a, b) => {
    if (a.category.key === "recon") return 1;
    if (b.category.key === "recon") return -1;
    return a.worst - b.worst;
  });
}

// countsBySeverity summarizes a group's findings for its header chip.
export function countsBySeverity(findings: FindingRecord[]): Partial<Record<Severity, number>> {
  const out: Partial<Record<Severity, number>> = {};
  for (const f of findings) {
    const s = f.finding.severity;
    out[s] = (out[s] ?? 0) + 1;
  }
  return out;
}
