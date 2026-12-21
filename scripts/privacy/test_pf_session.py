"""Exercise the embedded PF session script with local stubs. Never invoke PF."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

SOURCE = Path(__file__).resolve().parents[2] / "crates/tun-provider/src/pf-session.sh"
STUB = r'''
pf=stub
stub() {
    case "$*" in
        "-sr") if [ -f layout ]; then cat layout; else echo 'anchor "com.apple/*" all'; fi ;;
        "-a com.apple -s Anchors") echo '100.test' ;;
        "-v -s Interfaces") echo 'en0' ;;
        "-ss") if [ -e states ]; then echo existing; fi ;;
        "-si") if [ -e enabled ]; then echo 'Status: Enabled'; fi ;;
        "-E") touch enabled; echo 'Token: 12345' >&2 ;;
        "-X 12345") rm enabled ;;
        "-nv -a $anchor -f -") cat ;;
        "-nv -a $anchor -f session/input") cat session/input ;;
        "-a $anchor -f session/input") cp session/input active ;;
        "-a $anchor -f -") cat > active ;;
        "-a $anchor -sr")
            if [ -e active ] && [ -e interrupt ]; then rm interrupt; return 1; fi
            if [ -e active ]; then cat active; fi ;;
        "-a $anchor -F rules") rm active ;;
        *) echo "unexpected command: $*" >&2; return 1 ;;
    esac
}
'''


class Session(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        source = SOURCE.read_text().replace("pf=/sbin/pfctl", STUB).replace(
            "dir=/private/var/run/com.claycosmos.nodalroute.pf", "dir=session")
        self.script = source[:source.index("live_tun()")] + (
            "live_tun() { [ ! -e lost ]; }\n") + source[source.index("release()"):]
        self.script = self.script.replace("/private/var/run/com.claycosmos.nodalroute.pf.lock", "lock")
        self.script = self.script.replace("/bin/launchctl", "test_launch").replace("/sbin/ifconfig", "interfaces")
        self.script = self.script.replace('case "$1" in\narm)', r"""
chown() { :; }
stat() { [ "$1" = -f ] && [ "$2" = %m ] && python3 -c 'import os,sys; print(int(os.stat(sys.argv[1]).st_mtime))' "$3"; }
fingerprint() { if [ -f changed ]; then echo altered; else echo pinned; fi; }
start_watch() { echo fixture > session/session; }
watching() { return 0; }
test_launch() {
    if [ -f unloaded ]; then return 1; fi
    if [ "$1" = kickstart ]; then echo restarted > session/restart; return 0; fi
    if [ -f session/restart ]; then echo 'pid = 19'; fi
    if [ -f replaced ]; then echo 'pid = 33'; fi
    if [ -f current ] && [ ! -f session/restart ]; then echo 'pid = 12'; fi
}
uplink() { echo en7; }
ts_process() { echo "457 /fixed"; }
ts_signed() { [ ! -e unsigned ]; }
ts_sockets() { cat sockets; }
ts_route() { echo "interface: utun5"; }

interfaces() {
    if [ "${1:-}" = utun5 ]; then
        printf 'inet 100.92.3.8 --> 100.92.3.8\ninet6 fd7a:115c:a1e0::42 prefixlen 48\n'
        return
    fi
    printf 'utun22: UP\n inet 172.19.0.1\n'; }
case "$1" in
arm)""")
        self.script = self.script.replace("/sbin/route -n get 100.100.100.100", "ts_route")
        self.assertNotIn("/bin/launchctl", self.script)
        self.assertNotIn("/sbin/pfctl", self.script)
        self.assertNotIn("/private/var", self.script)

    def invoke(self, action, ok=True, iface="utun1", pid="12", extra="", policy="", paused=False, region=False, tailscale=False):
        p = subprocess.run(["/bin/sh", "-c", self.script, "test", action, iface, pid,
                            extra if action == "recover" else extra + 'block drop out quick all label "nodalroute-lock"',
                            "", "", "", policy, "1" if paused else "0", "501" if region else "0",
                            "100.92.3.8" if tailscale else ""],
                           cwd=self.root, capture_output=True, text=True, timeout=5)
        self.assertEqual(p.returncode == 0, ok, p.stderr)
        if ok:
            self.assertEqual(p.stdout.strip(), "ok")

    def test_tailnet_only_signed_live_sockets_and_virtual_network(self):
        sockets = self.root / "sockets"
        sockets.write_text("p457\nn192.168.1.5:51234->203.0.113.2:443\n"
                           "n[2001:db8::2]:50100->[2001:db8::3]:80\n"
                           "n192.168.1.5:5000->10.0.0.5:443\nn192.168.1.5:5000->100.116.0.1:443\n"
                           "n192.168.1.5:5000->198.18.0.5:443\n"
                           "n*:41641\nn192.168.1.5:5000->1.2.3.4:22\n"
                           "n192.168.1.5:5000->any:443\nn1.2.3.4:70000->1.1.1.1:443\n"
                           "p123\nn192.168.1.5:51235->1.2.3.4:443\n")
        self.invoke("arm", policy='{"mode":"node"}', tailscale=True, paused=True)
        path = self.root / "active"
        text = path.read_text()
        self.assertEqual(text.count('label "nr-ts"'), 4, text)
        self.assertIn('on utun5 inet from 100.92.3.8 to 100.64.0.0/10', text)
        self.assertIn('on en7 inet proto tcp from 192.168.1.5 port 51234 to 203.0.113.2 port 443 user root no state', text)
        self.assertIn('on en7 inet6 proto tcp from 2001:db8::2 port 50100 to 2001:db8::3 port 80 user root', text)
        self.assertTrue(text.splitlines()[-1].startswith("block drop out quick"))
        sockets.write_text("p457\nn192.168.1.5:51241->203.0.113.2:443\n")
        self.invoke("pulse", iface="fixture")
        self.assertNotIn("51234", path.read_text())
        self.assertIn("51241", path.read_text())
        pin = self.root / "session/tailscale"
        pin.write_text("100.92.3.9")
        self.invoke("pulse", iface="fixture")
        self.assertNotIn("nr-ts", path.read_text())
        pin.write_text("100.92.3.8")
        self.invoke("pulse", iface="fixture")
        self.assertIn("nr-ts", path.read_text())
        (self.root / "unsigned").touch()
        self.invoke("pulse", iface="fixture")
        self.assertNotIn("nr-ts", path.read_text())
        self.invoke("release")
        self.invoke("arm", ok=False, policy="{}", tailscale=True)
        self.assertFalse(path.exists())

    def test_tailnet_disabled_by_default_and_revoked_with_region(self):
        (self.root / "sockets").write_text("p457\nn192.168.1.5:52120->203.0.113.2:443\n")
        path = self.root / "active"
        self.invoke("arm", policy="{}")
        self.invoke("pulse", iface="fixture")
        self.assertNotIn("nr-ts", path.read_text())
        self.invoke("release")
        self.invoke("arm", policy="{}", region=True, tailscale=True)
        self.assertIn("nr-ts", path.read_text())
        (self.root / "session/drift").write_text("1")
        for _ in range(2):
            self.invoke("pulse", iface="fixture")
            self.assertNotIn("nr-ts", path.read_text())
        self.invoke("release")

    def test_policy_survives_tun_loss_and_rejects_retarget(self):
        self.invoke("arm", policy='{"mode":"node"}', paused=True)
        session = self.root / "session"
        self.assertTrue((session / "paused").exists())
        self.invoke("retarget", False, extra="pass out on utun1 all\n")
        self.invoke("pulse", False, iface="stale")
        self.invoke("pulse", iface="fixture")
        self.assertEqual((session / "verified").read_bytes(), (session / "live").read_bytes())
        (self.root / "lost").touch()
        self.invoke("pulse", False, iface="fixture")
        self.assertFalse((session / "verified").exists())
        self.assertTrue((self.root / "active").exists())
        self.invoke("release")
        self.assertFalse(session.exists())

    def test_region_revokes_peers_and_lan_until_release(self):
        for fault in ("drift", "expired"):
            with self.subTest(fault=fault):
                self.invoke("arm", policy='{"mode":"region"}', region=True,
                            extra="pass out on lo0 all\npass out on utun1 all\n"
                                  "pass out inet proto udp to 1.1.1.1\npass out inet to 10.0.0.0/8\n")
                session = self.root / "session"
                drift = session / "drift"
                active = self.root / "active"
                self.invoke("pulse", iface="fixture")
                self.assertIn("1.1.1.1", active.read_text())
                if fault == "drift":
                    drift.write_text("1")
                else:
                    os.utime(drift, (1, 1))
                self.invoke("pulse", iface="fixture")
                self.assertTrue((session / "blocked").exists())
                self.assertEqual(active.read_text().splitlines(), [
                    "pass out on lo0 all", "pass out on utun1 all",
                    'block drop out quick all label "nodalroute-lock"'])
                drift.write_text("")
                self.invoke("pulse", iface="fixture")
                self.assertNotIn("1.1.1.1", active.read_text())
                self.invoke("release")

    def test_region_revokes_even_when_tun_is_down(self):
        self.invoke("arm", policy='{"mode":"region"}', paused=True, region=True,
                    extra="pass out on lo0 all\npass out on utun1 all\n"
                          "pass out inet proto udp to 1.1.1.1\npass out inet to 10.0.0.0/8\n")
        session = self.root / "session"
        active = self.root / "active"
        (self.root / "lost").touch()
        (session / "drift").write_text("1")
        # Even when TUN is lost (live_tun fails), pulse must strip peers & LAN and mark blocked.
        self.invoke("pulse", False, iface="fixture")
        self.assertTrue((session / "blocked").exists())
        self.assertFalse((session / "verified").exists())
        self.assertEqual(active.read_text().splitlines(), [
            "pass out on lo0 all", "pass out on utun1 all",
            'block drop out quick all label "nodalroute-lock"'])
        self.invoke("release")

    def test_restart_rebinds_changed_interface_and_updates_pid(self):
        self.invoke("arm", extra="pass out on utun1 all\n")
        self.invoke("recover", iface="fixture")
        self.assertIn("on utun22 ", (self.root / "active").read_text())
        self.assertTrue((self.root / "session/live").read_text().startswith("utun22 19 "))
        self.invoke("verify")

    def test_restart_with_tailscale_refreshes_rules_immediately(self):
        (self.root / "sockets").write_text("p457\nn192.168.1.5:53100->203.0.113.2:443\n")
        self.invoke("arm", policy='{"mode":"node"}', tailscale=True,
                    extra="pass out on utun1 all\n")
        self.invoke("recover", iface="fixture")
        text = (self.root / "active").read_text()
        self.assertIn("on utun22 ", text)
        self.assertIn('label "nr-ts"', text)
        self.assertIn("53100", text)
        self.invoke("verify")
        (self.root / "session/restart").unlink()
        self.invoke("release")

    def test_recovery_rejects_mutation_bootout_foreign_pid_and_stale_session(self):
        self.invoke("arm")
        self.invoke("recover", False, iface="stale")
        for case in ("changed", "unloaded", "replaced"):
            flag = self.root / case
            flag.touch()
            self.invoke("recover", False, iface="fixture")
            self.assertFalse((self.root / "session/restart").exists())
            self.assertTrue((self.root / "active").exists())
            flag.unlink()
        self.invoke("release")

    def test_rebind_only_on_confirmed_new_uplink(self):
        self.invoke("arm")
        (self.root / "current").touch()
        self.invoke("recover", False, iface="fixture", extra="en0")
        self.assertFalse((self.root / "session/restart").exists())
        self.invoke("recover", iface="fixture", extra="en7")
        self.assertTrue((self.root / "session/live").read_text().startswith("utun22 19 "))

    def test_retarget_does_not_flush_or_accept_stale_pid(self):
        self.invoke("arm")
        self.invoke("retarget", False, pid="99")
        self.invoke("retarget", extra="pass out on utun1 all\n")
        self.assertIn("on utun1 ", (self.root / "active").read_text())
        self.invoke("verify")
        self.invoke("release")

    def test_disconnect_does_not_release(self):
        self.invoke("arm")
        self.invoke("verify")
        self.invoke("arm", False)
        (self.root / "lost").touch()
        self.invoke("verify", False)
        self.assertTrue((self.root / "active").exists())
        self.invoke("release")
        self.invoke("release")
        self.assertEqual(list(self.root.iterdir()), [self.root / "lost"])

    def test_reject_preexisting_states(self):
        (self.root / "states").touch()
        self.invoke("arm", False)
        self.assertEqual(list(self.root.iterdir()), [self.root / "states"])

    def test_system_sharing_layout_and_unknown_rules(self):
        layout = self.root / "layout"
        system = ('scrub-anchor "com.apple/*" all fragment reassemble\n'
                  'scrub-anchor "com.apple.internet-sharing" all fragment reassemble\n'
                  'anchor "com.apple/*" all\nanchor "com.apple.internet-sharing" all\n')
        layout.write_text(system)
        self.invoke("arm")
        self.invoke("release")
        for extra in ['pass out quick all\n', 'anchor "other" all\n']:
            layout.write_text(extra + system)
            self.invoke("arm", False)
        layout.write_text('anchor "com.apple.internet-sharing" all\nanchor "com.apple/*" all\n')
        self.invoke("arm", False)

    def test_rollback_on_readback_failure(self):
        (self.root / "interrupt").touch()
        self.invoke("arm", False)
        self.assertEqual(list(self.root.iterdir()), [])

    def test_verify_rejects_new_states_without_flushing(self):
        self.invoke("arm")
        (self.root / "states").touch()
        self.invoke("verify", False)
        self.invoke("release")
        self.assertEqual(list(self.root.iterdir()), [self.root / "states"])

    def test_foreign_rules_are_never_removed(self):
        self.invoke("arm")
        path = self.root / "active"
        path.write_text("foreign")
        self.invoke("verify", False)
        self.invoke("release", False)
        self.assertEqual(path.read_text(), "foreign")


if __name__ == "__main__":
    unittest.main()
