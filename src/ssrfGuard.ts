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
  if (a >= 224) return true; // multicast and reserved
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

/**
 * Allowlist, not blocklist: an IPv6 literal passes only if it is global unicast (2000::/3)
 * outside the ranges that tunnel to or document other addresses, or an IPv4-mapped public
 * address. Everything else (loopback, ::/96, NAT64, unique/site/link-local, multicast) is refused.
 */
function isBlockedIpv6(groups: number[]): boolean {
  const [first, second] = groups;
  const mapped = groups.slice(0, 5).every((g) => g === 0) && groups[5] === 0xffff;
  if (mapped) {
    const [hi, lo] = [groups[6], groups[7]];
    return isPrivateIpv4([hi >> 8, hi & 0xff, lo >> 8, lo & 0xff]);
  }
  if ((first & 0xe000) !== 0x2000) return true; // not global unicast
  if (first === 0x2002) return true; // 6to4: wraps an IPv4 address
  if (first === 0x2001 && (second === 0 || second === 0x0db8)) return true; // Teredo, documentation
  return false;
}

function hostnameBlocked(hostname: string): boolean {
  // "localhost." and "localhost" are the same DNS name, so trailing dots are dropped first.
  const host = hostname.toLowerCase().replace(/^\[/, "").replace(/\]$/, "").replace(/\.+$/, "");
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
  if (host.includes(":")) {
    const v6 = parseIpv6(host);
    return v6 ? isBlockedIpv6(v6) : true; // an IPv6 literal we cannot read is refused
  }
  return false;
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
