const METADATA_HOSTS = new Set(
  [
    "metadata.google.internal",
    "metadata.goog",
    "169.254.169.254",
    "instance-data",
  ].map((h) => h.toLowerCase()),
);

const BLOCKED_HOSTNAMES = new Set(["localhost", "0.0.0.0"]);

function parseIpv4(host: string): number[] | null {
  const parts = host.split(".");
  if (parts.length !== 4) {
    return null;
  }
  const octets: number[] = [];
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) {
      return null;
    }
    const n = Number(part);
    if (n < 0 || n > 255) {
      return null;
    }
    octets.push(n);
  }
  return octets;
}

function isPrivateIpv4(octets: number[]): boolean {
  const [a, b] = octets;
  if (a === 10) return true;
  if (a === 127) return true;
  if (a === 0) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT / shared address space
  return false;
}

/** Expands an IPv6 literal (as new URL() prints it) into eight 16-bit groups. */
function parseIpv6(host: string): number[] | null {
  if (!host.includes(":")) {
    return null;
  }
  const halves = host.split("::");
  if (halves.length > 2) {
    return null;
  }
  const toGroups = (part: string): number[] | null => {
    if (part === "") return [];
    const out: number[] = [];
    for (const g of part.split(":")) {
      if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
      out.push(parseInt(g, 16));
    }
    return out;
  };
  const head = toGroups(halves[0]);
  const tail = halves.length === 2 ? toGroups(halves[1]) : [];
  if (!head || !tail) {
    return null;
  }
  if (halves.length === 1) {
    return head.length === 8 ? head : null;
  }
  const fill = 8 - head.length - tail.length;
  return fill < 1 ? null : [...head, ...new Array<number>(fill).fill(0), ...tail];
}

function isBlockedIpv6(groups: number[]): boolean {
  const first = groups[0];
  if (groups.slice(0, 7).every((g) => g === 0) && groups[7] <= 1) {
    return true; // :: and ::1
  }
  if ((first & 0xfe00) === 0xfc00) return true; // fc00::/7 unique local
  if ((first & 0xffc0) === 0xfe80) return true; // fe80::/10 link-local
  // ::ffff:a.b.c.d (IPv4-mapped) and 64:ff9b::a.b.c.d (NAT64) reach the embedded IPv4 address.
  const mapped = groups.slice(0, 5).every((g) => g === 0) && groups[5] === 0xffff;
  const nat64 = first === 0x64 && groups[1] === 0xff9b && groups.slice(2, 6).every((g) => g === 0);
  if (mapped || nat64) {
    const [hi, lo] = [groups[6], groups[7]];
    return isPrivateIpv4([hi >> 8, hi & 0xff, lo >> 8, lo & 0xff]);
  }
  return false;
}

function hostnameBlocked(hostname: string): boolean {
  const host = hostname.toLowerCase().replace(/^\[/, "").replace(/\]$/, "");
  if (BLOCKED_HOSTNAMES.has(host) || METADATA_HOSTS.has(host)) {
    return true;
  }
  if (host.endsWith(".localhost") || host.endsWith(".local")) {
    return true;
  }
  const v4 = parseIpv4(host);
  if (v4) {
    return isPrivateIpv4(v4);
  }
  const v6 = parseIpv6(host);
  return v6 ? isBlockedIpv6(v6) : false;
}

export type SsrfGuardResult =
  | { ok: true; url: URL }
  | { ok: false; reason: string };

/**
 * Rejects URLs that target private networks, link-local, or cloud metadata endpoints.
 */
export function ssrfGuard(input: string): SsrfGuardResult {
  let url: URL;
  try {
    url = new URL(input);
  } catch {
    return { ok: false, reason: "invalid URL" };
  }

  const protocol = url.protocol.toLowerCase();
  if (protocol !== "http:" && protocol !== "https:") {
    return { ok: false, reason: "unsupported protocol" };
  }

  const hostname = url.hostname;
  if (!hostname) {
    return { ok: false, reason: "missing hostname" };
  }

  if (hostnameBlocked(hostname)) {
    return { ok: false, reason: "blocked host" };
  }

  return { ok: true, url };
}

/**
 * Returns true if the URL is allowed for outbound fetches.
 */
export function isAllowedUrl(input: string): boolean {
  return ssrfGuard(input).ok;
}
