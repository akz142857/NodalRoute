import test from "node:test";
import assert from "node:assert/strict";
import {
  formatShortFingerprint,
  indexSelfHostedByTag,
  normalizeServerHost,
  summarizeAuditFindings,
  validateSshForm,
} from "../src/selfHosted.ts";

test("validateSshForm accepts valid targets and blocks injection or loopback hosts", () => {
  const ok = validateSshForm(" admin_01 ", " [2001:db8::10] ", "2222");
  assert.equal(ok.ok, true);
  assert.deepEqual(ok.normalized, { user: "admin_01", host: "2001:db8::10", port: 2222 });

  assert.equal(validateSshForm("-oProxyCommand=id", "198.51.100.1", 22).errorKey, "ssh_user_invalid");
  assert.equal(validateSshForm("root;id", "198.51.100.1", 22).errorKey, "ssh_user_invalid");
  assert.equal(validateSshForm("root", "-oProxyJump=evil", 22).errorKey, "ssh_host_invalid");
  assert.equal(validateSshForm("root", "127.0.0.1", 22).errorKey, "ssh_host_invalid");
  assert.equal(validateSshForm("root", "localhost", 22).errorKey, "ssh_host_invalid");
  assert.equal(validateSshForm("root", "198.51.100.1", 0).errorKey, "ssh_port_invalid");
  assert.equal(validateSshForm("root", "198.51.100.1", 70000).errorKey, "ssh_port_invalid");
});

test("helpers normalize hosts, shorten fingerprints, index bindings and count severities", () => {
  assert.equal(normalizeServerHost(" Node.Example.COM. "), "node.example.com");
  const fp = "a".repeat(64);
  assert.equal(formatShortFingerprint(fp), `${"a".repeat(12)}…${"a".repeat(12)}`);

  const counts = summarizeAuditFindings([
    { id: "1", category: "deployment", severity: "pass", title: "", detail: "", remediation: null },
    { id: "2", category: "isolation", severity: "warn", title: "", detail: "", remediation: null },
    { id: "3", category: "listeners", severity: "critical", title: "", detail: "", remediation: null },
    { id: "4", category: "tls", severity: "info", title: "", detail: "", remediation: null },
  ]);
  assert.deepEqual(counts, { pass: 1, info: 1, warn: 1, critical: 1 });

  const idx = indexSelfHostedByTag([
    {
      id: "sh-1",
      profile_id: "p1",
      last_node_tag: "Self-HY2",
      endpoint: { protocol: "hysteria2", server: "198.51.100.20", server_port: 443, sni: null },
      ssh: { user: "root", host: "198.51.100.20", port: 22 },
      trusted_cert_pin: null,
      last_backup_id: null,
      marked_at: "2026-12-18T00:00:00Z",
      updated_at: "2026-12-18T00:00:00Z",
    },
  ]);
  assert.equal(idx.get("Self-HY2")?.id, "sh-1");
});
