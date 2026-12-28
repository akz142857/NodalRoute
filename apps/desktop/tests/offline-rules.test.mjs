import assert from "node:assert/strict";
import test from "node:test";
import {
  formatRuleSize,
  isOfflineIpOrAsnQuery,
  isValidIpv4,
  isValidIpv6,
  normalizeOfflineQuery,
  parseRuleFailure,
} from "../src/offlineIp.ts";

test("I113: isOfflineIpOrAsnQuery accepts valid IPv4, IPv6, and ASN inputs", () => {
  for (const valid of [
    "1.1.1.1",
    "127.0.0.1",
    "255.255.255.255",
    "0.0.0.0",
    "::1",
    "::",
    "2606:4700:4700::1111",
    "2001:db8:0:0:0:0:2:1",
    "::ffff:1.1.1.1",
    "0:0:0:0:0:ffff:1.1.1.1",
    "AS13335",
    "as13335",
    "As13335",
    "aS4294967295",
    " 1.1.1.1 ",
  ]) {
    assert.equal(isOfflineIpOrAsnQuery(valid), true, `expected valid: ${valid}`);
  }
});

test("I113: isOfflineIpOrAsnQuery rejects hex-only domains, malformed literals, and oversized ASNs", () => {
  for (const invalid of [
    "",
    "   ",
    "cafe.de",
    "dead.be",
    "feed.cafe",
    "a.b",
    "claude.ai",
    "...",
    ":::",
    ":1",
    "1:",
    "2001::db8::1",
    "1:2:3:4:5:6:7:8:9",
    "999.1.1.1",
    "1.2.3",
    "01.2.3.4",
    "AS",
    "AS13335x",
    "AS4294967296",
    "AS99999999999",
  ]) {
    assert.equal(isOfflineIpOrAsnQuery(invalid), false, `expected invalid: ${invalid}`);
  }
});

test("normalizeOfflineQuery canonicalizes case for cache hits", () => {
  assert.equal(normalizeOfflineQuery("  as13335 "), "AS13335");
  assert.equal(normalizeOfflineQuery("2606:4700:ABCD::1"), "2606:4700:abcd::1");
  assert.equal(isValidIpv4("1.1.1.1"), true);
  assert.equal(isValidIpv6("::1"), true);
});

test("I107: parseRuleFailure validates HTTP status range 100..=599", () => {
  assert.deepEqual(parseRuleFailure("certificate"), { kind: "certificate" });
  assert.deepEqual(parseRuleFailure("storage"), { kind: "storage" });
  assert.deepEqual(parseRuleFailure("timeout"), { kind: "timeout" });
  assert.deepEqual(parseRuleFailure("http_404"), { kind: "http", status: "404" });
  assert.deepEqual(parseRuleFailure("http_503"), { kind: "http", status: "503" });
  assert.deepEqual(parseRuleFailure("http_000"), { kind: "network" });
  assert.deepEqual(parseRuleFailure("http_099"), { kind: "network" });
  assert.deepEqual(parseRuleFailure("http_600"), { kind: "network" });
  assert.deepEqual(parseRuleFailure("http_999"), { kind: "network" });
  assert.deepEqual(parseRuleFailure("arbitrary"), { kind: "network" });
});

test("formatRuleSize omits non-positive sizes and formats human-readable units", () => {
  assert.equal(formatRuleSize(0), null);
  assert.equal(formatRuleSize(-10), null);
  assert.equal(formatRuleSize(512), "512 B");
  assert.equal(formatRuleSize(1536), "1.5 KB");
  assert.equal(formatRuleSize(200 * 1024), "200 KB");
  assert.equal(formatRuleSize(2.5 * 1024 * 1024), "2.5 MB");
});
