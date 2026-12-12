import { describe, expect, it } from "vitest";
import { isAllowedUrl } from "../src/ssrfGuard.js";

describe("ssrfGuard: host spellings the URL parser rewrites", () => {
  // new URL() turns [::ffff:127.0.0.1] into [::ffff:7f00:1]; both must be refused.
  it.each([
    "http://[::ffff:127.0.0.1]/",
    "http://[::ffff:7f00:1]/",
    "http://[::ffff:a9fe:a9fe]/latest/meta-data/",
    "http://[::ffff:10.0.0.5]/",
    "http://[fd12:3456::1]/",
    "http://2130706433/",
    "http://0x7f.0.0.1/",
    "http://[::127.0.0.1]/", // IPv4-compatible ::/96
    "http://[64:ff9b:1::a00:5]/", // local-use NAT64
    "http://[2002:7f00:1::]/", // 6to4 wrapping 127.0.0.1
    "http://[fec0::1]/", // deprecated site-local
    "http://[ff02::1]/", // multicast
    "http://[2001:db8::1]/", // documentation range
    "http://localhost./", // a trailing dot is the same name in DNS
    "http://metadata.google.internal./computeMetadata/v1/",
    "http://LOCALHOST../",
    "http://foo.localhost./",
  ])("refuses %s", (url) => {
    expect(isAllowedUrl(url)).toBe(false);
  });

  // Ordinary domains that merely start with "fc", "fd" or "fe80" are public names, not IPv6.
  it.each(["https://fcbarcelona.com/", "https://fdic.gov/", "https://[::ffff:8.8.8.8]/", "https://[2606:4700:4700::1111]/"])(
    "allows %s",
    (url) => {
      expect(isAllowedUrl(url)).toBe(true);
    },
  );
});
