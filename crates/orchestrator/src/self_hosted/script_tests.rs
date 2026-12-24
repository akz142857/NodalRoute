//! Runs the embedded server scripts against a temporary directory tree with
//! stubbed systemd commands. Never opens SSH, uses the network or needs root.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::Value;

use super::scripts::{
    AUDIT_SCRIPT, DIAGNOSE_SCRIPT, HARDENING_DISARM_SCRIPT, HARDENING_ROLLBACK_SCRIPT,
    build_hardening_apply_script,
};

const DROPIN: &str = "# Managed by NodalRoute (minimal reversible security drop-in for sing-box.service)\n[Service]\nPrivateTmp=yes\n";
const ID: &str = "nr_20260101000000_00000001";

const SYSTEMCTL: &str = r#"#!/bin/sh
dropin="$ROOT/etc/systemd/system/sing-box.service.d/90-nodalroute-hardening.conf"
case "$*" in
  "show "*)
    echo "LoadState=loaded"; echo "ActiveState=active"
    echo "ExecStart={ path=$ROOT/usr/bin/sing-box ; argv[]=$ROOT/usr/bin/sing-box -c $ROOT/etc/sing-box/config.json run ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=7 ; code=(null) ; status=0/0 }"
    echo "FragmentPath=$ROOT/etc/unit"
    pending="$ROOT/run/systemd/system/sing-box.service.d/91-nodalroute-pending.conf"
    list=""
    if [ -f "$dropin" ]; then list="$dropin"; fi
    if [ -f "$pending" ]; then list="$list $pending"; fi
    echo "DropInPaths=$list" ;;
  "is-active --quiet sing-box.service") [ -f "$ROOT/active" ] ;;
  "is-active --quiet "*.timer) [ -f "$ROOT/timer" ] ;;
  "is-active "*.service) echo inactive; exit 3 ;;
  "stop "*.timer) rm -f "$ROOT/timer" ;;
  "restart sing-box.service")
    if [ -f "$ROOT/broken" ]; then rm -f "$ROOT/active"; exit 1; fi
    touch "$ROOT/active" ;;
esac
"#;

const FLOCK: &str = r#"#!/bin/sh
exec python3 -c '
import fcntl, sys, time
args = sys.argv[1:]
wait = 0 if args[0] == "-n" else float(args[1]) / 100 if args[0] == "-w" else 60
end = time.monotonic() + wait
while True:
    try:
        fcntl.flock(9, fcntl.LOCK_EX | fcntl.LOCK_NB)
        sys.exit(0)
    except OSError:
        if time.monotonic() >= end:
            sys.exit(1)
        time.sleep(0.02)
' "$@"
"#;

// The unreadable configuration stands for a file that only root can read.
const SUDO: &str = r#"#!/bin/sh
shift
cfg="$ROOT/etc/sing-box/config.json"
chmod 600 "$cfg"
FAKE_UID=0 "$@"
code=$?
chmod 000 "$cfg"
exit $code
"#;

struct Server {
    dir: tempfile::TempDir,
    uid: &'static str,
}

impl Server {
    fn new() -> Self {
        let server = Self { dir: tempfile::tempdir().unwrap(), uid: "0" };
        for sub in ["bin", "etc/sing-box", "etc/systemd/system", "usr/bin", "run/systemd/system", "var/backups"] {
            fs::create_dir_all(server.path(sub)).unwrap();
        }
        fs::write(server.path("etc/sing-box/config.json"), "{\"inbounds\":[]}\n").unwrap();
        fs::write(server.path("etc/unit"), "[Service]\n").unwrap();
        fs::write(server.path("active"), "").unwrap();
        fs::create_dir_all(server.path("proc/sys/kernel/random")).unwrap();
        fs::write(server.path("proc/sys/kernel/random/boot_id"), "first\n").unwrap();
        for (name, body) in [
            ("bin/systemctl", SYSTEMCTL),
            ("bin/flock", FLOCK),
            ("bin/sudo", SUDO),
            ("bin/id", "#!/bin/sh\necho \"$FAKE_UID\"\n"),
            ("bin/systemd-run", "#!/bin/sh\ntouch \"$ROOT/timer\"\n"),
            ("bin/date", "#!/bin/sh\nif [ -f \"$ROOT/full\" ] && [ \"$1\" = -u ]; then exit 1; fi\nexec /bin/date \"$@\"\n"),
            ("usr/bin/sing-box", "#!/bin/sh\nexit 0\n"),
        ] {
            use std::os::unix::fs::PermissionsExt;
            fs::write(server.path(name), body).unwrap();
            fs::set_permissions(server.path(name), fs::Permissions::from_mode(0o755)).unwrap();
        }
        server
    }

    fn path(&self, sub: &str) -> PathBuf {
        self.dir.path().join(sub)
    }

    fn dropin(&self) -> PathBuf {
        self.path("etc/systemd/system/sing-box.service.d/90-nodalroute-hardening.conf")
    }

    fn backup(&self, id: &str) -> PathBuf {
        self.path("var/backups/nodalroute-sing-box").join(id)
    }

    fn command(&self, program: &Path) -> Command {
        let mut cmd = Command::new(program);
        cmd.env("ROOT", self.dir.path())
            .env("FAKE_UID", self.uid)
            .env("PATH", format!("{}:{}", self.path("bin").display(), std::env::var("PATH").unwrap()));
        cmd
    }

    fn run(&self, script: &str, args: &[&str]) -> Value {
        let root = self.dir.path().display().to_string();
        let mut script = script.to_owned();
        for prefix in ["/etc/", "/usr/bin/sing-box", "/run/nodalroute", "/run/systemd", "/proc/sys/kernel/random", "/var/backups", "/var/lib"] {
            script = script.replace(prefix, &format!("{root}{prefix}"));
        }
        let file = self.path("input");
        fs::write(&file, script).unwrap();
        let out = self
            .command(Path::new("/bin/sh"))
            .args(["-s", "--"])
            .args(args)
            .stdin(Stdio::from(fs::File::open(file).unwrap()))
            .output()
            .unwrap();
        serde_json::from_slice(&out.stdout).unwrap_or_else(|_| {
            panic!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr))
        })
    }

    fn pending(&self) -> PathBuf {
        self.path("run/systemd/system/sing-box.service.d/91-nodalroute-pending.conf")
    }

    // Everything under /run disappears, including transient timers.
    fn reboot(&self) {
        fs::remove_dir_all(self.path("run")).unwrap();
        fs::create_dir_all(self.path("run/systemd/system")).unwrap();
        let _ = fs::remove_file(self.path("timer"));
        fs::write(self.path("proc/sys/kernel/random/boot_id"), "second\n").unwrap();
    }

    fn isolation(&self) -> Value {
        self.run(AUDIT_SCRIPT, &["audit", "shadowsocks", "8080"])["isolation"].take()
    }

    fn digest(&self) -> String {
        self.run(AUDIT_SCRIPT, &["audit", "shadowsocks", "8080"])["deployment"]["state_digest"]
            .as_str()
            .unwrap()
            .to_owned()
    }

    fn apply(&self, id: &str) -> Value {
        let digest = self.digest();
        self.run(&build_hardening_apply_script(DROPIN), &["apply", id, "90", "file", &digest])
    }

    fn disarm(&self, id: &str) -> Value {
        self.run(HARDENING_DISARM_SCRIPT, &["disarm", id])
    }

    fn rollback(&self, id: &str, mode: &str) -> Value {
        self.run(HARDENING_ROLLBACK_SCRIPT, &["rollback", id, mode])
    }

    // What the systemd timer runs when the window ends.
    fn timer(&self, id: &str) -> Command {
        let mut cmd = self.command(Path::new("/bin/sh"));
        cmd.arg(self.backup(id).join("rollback.sh"));
        cmd
    }
}

#[test]
fn applied_change_can_be_committed_or_restored() {
    let server = Server::new();
    assert_eq!(server.apply(ID)["ok"], true);
    assert_eq!(fs::read_to_string(server.pending()).unwrap(), DROPIN);
    assert!(!server.dropin().exists());
    assert_eq!(server.isolation()["nodalroute_dropin_present"], true);
    assert_eq!(server.disarm(ID)["disarmed"], true);
    assert_eq!(fs::read_to_string(server.dropin()).unwrap(), DROPIN);
    assert!(!server.pending().exists());
    assert!(!server.path("timer").exists());
    assert!(server.timer(ID).status().unwrap().success());
    assert!(server.dropin().exists(), "a committed change must outlive the timer");
    assert_eq!(server.rollback(ID, "manual")["restored"], true);
    assert!(!server.dropin().exists());
}

#[test]
fn failed_rollback_keeps_the_server_timer() {
    let server = Server::new();
    assert_eq!(server.apply(ID)["ok"], true);
    fs::write(server.path("broken"), "").unwrap();
    assert_eq!(server.rollback(ID, "post_fail")["restored"], false);
    assert!(server.path("timer").exists(), "the timer is the only remaining recovery");
    fs::remove_file(server.path("broken")).unwrap();
    assert!(server.timer(ID).status().unwrap().success());
    assert!(server.path("active").exists() && !server.pending().exists());

    let server = Server::new();
    fs::write(server.path("broken"), "").unwrap();
    assert_eq!(server.apply(ID)["rolled_back"], false);
    assert!(server.path("timer").exists(), "a failed apply must keep the timer too");
}

#[test]
fn timer_waits_for_a_slow_operation_instead_of_giving_up() {
    let server = Server::new();
    assert_eq!(server.apply(ID)["ok"], true);
    // The stub scales `flock -w 30` to 0.3 s. The lock is held for longer.
    let mut holder = server
        .command(Path::new("/bin/sh"))
        .args(["-c", "exec 9>\"$ROOT/run/nodalroute-sing-box.lock\"; flock -n 9; touch \"$ROOT/held\"; sleep 1.5"])
        .spawn()
        .unwrap();
    while !server.path("held").exists() {
        std::thread::sleep(Duration::from_millis(10));
    }
    let done = server.timer(ID).status().unwrap();
    holder.wait().unwrap();
    assert!(done.success() && !server.pending().exists());
}

#[test]
fn commit_is_atomic_and_repeatable() {
    let server = Server::new();
    assert_eq!(server.apply(ID)["ok"], true);
    fs::write(server.path("full"), "").unwrap();
    assert_eq!(server.disarm(ID)["error"], "commit_write_failed");
    fs::remove_file(server.path("full")).unwrap();
    assert!(!server.backup(ID).join("committed").exists(), "an empty marker would block the rollback");

    assert_eq!(server.disarm(ID)["disarmed"], true);
    let again = server.disarm(ID);
    assert_eq!((&again["ok"], &again["backup_id"]), (&true.into(), &ID.into()));
}

#[test]
fn manual_restore_keeps_external_edits_and_missing_backups_fail() {
    let server = Server::new();
    assert_eq!(server.apply(ID)["ok"], true);
    assert_eq!(server.disarm(ID)["ok"], true);
    fs::write(server.dropin(), "[Service]\nMemoryMax=1G\n").unwrap();
    assert_eq!(server.rollback(ID, "manual")["error"], "dropin_changed");
    assert!(fs::read_to_string(server.dropin()).unwrap().contains("MemoryMax"));

    let server = Server::new();
    fs::create_dir_all(server.dropin().parent().unwrap()).unwrap();
    fs::write(server.dropin(), "[Service]\nUMask=0077\n").unwrap();
    assert_eq!(server.apply(ID)["ok"], true);
    assert_eq!(server.disarm(ID)["ok"], true);
    fs::remove_file(server.backup(ID).join("prev-dropin.conf")).unwrap();
    assert_eq!(server.rollback(ID, "manual")["restored"], false);
    assert!(server.dropin().exists(), "a lost backup must not delete the current file");
}

#[test]
fn a_backup_that_would_not_be_newest_is_refused() {
    let server = Server::new();
    fs::create_dir_all(server.backup("nr_20270101000000_00000001")).unwrap();
    assert_eq!(server.apply(ID)["error"], "backup_not_newest");
    assert!(!server.pending().exists() && !server.path("timer").exists());
}

#[test]
fn sudo_accounts_get_the_same_digest_as_the_apply_step() {
    use std::os::unix::fs::PermissionsExt;
    let mut server = Server::new();
    server.uid = "1000";
    let config = server.path("etc/sing-box/config.json");
    fs::write(&config, b"{\"inbounds\":[]}\r\n// caf\xe9\r\n").unwrap();
    fs::set_permissions(&config, fs::Permissions::from_mode(0o000)).unwrap();
    assert_eq!(server.apply(ID)["ok"], true);
}

#[test]
fn blocked_dns_does_not_delay_the_server_report() {
    let server = Server::new();
    fs::write(
        server.path("sitecustomize.py"),
        "import socket, time\ndef stuck(*a, **k):\n    time.sleep(6)\n    raise socket.gaierror()\nsocket.getaddrinfo = stuck\n",
    )
    .unwrap();
    let script = DIAGNOSE_SCRIPT.replace("timeout=10.0", "timeout=0.2").replace(
        "python3 - <<'PY'",
        "PYTHONPATH=\"$ROOT\" python3 - <<'PY'",
    );
    let started = Instant::now();
    let report = server.run(&script, &["diagnose", "shadowsocks", "8080"]);
    assert_eq!(report["probes"].as_array().unwrap().len(), 8);
    assert!(started.elapsed() < Duration::from_secs(4), "{:?}", started.elapsed());
}

#[test]
fn a_reboot_inside_the_window_drops_the_unconfirmed_change() {
    let server = Server::new();
    fs::create_dir_all(server.dropin().parent().unwrap()).unwrap();
    fs::write(server.dropin(), "[Service]\nUMask=0077\n").unwrap();
    assert_eq!(server.apply(ID)["ok"], true);
    assert_eq!(server.isolation()["latest_backup_restored"], false);
    server.reboot();
    assert_eq!(fs::read_to_string(server.dropin()).unwrap(), "[Service]\nUMask=0077\n");
    let state = server.isolation();
    assert_eq!(state["latest_backup_restored"], true);
    assert_eq!(state["restorable_backup_id"], Value::Null);
    assert_eq!(server.disarm(ID)["ok"], false, "the change is gone and cannot be confirmed");
    assert_eq!(server.rollback(ID, "manual")["error"], "backup_already_restored");
}

#[test]
fn an_earlier_hardening_stays_restorable_after_a_later_one_failed() {
    const LATER: &str = "nr_20260102000000_00000001";
    let server = Server::new();
    assert_eq!(server.apply(ID)["ok"], true);
    assert_eq!(server.disarm(ID)["ok"], true);
    assert_eq!(server.apply(LATER)["ok"], true);
    assert_eq!(server.rollback(ID, "manual")["error"], "stale_backup_rejected");
    assert_eq!(server.rollback(LATER, "post_fail")["restored"], true);
    assert_eq!(server.isolation()["latest_backup_id"], LATER);
    assert_eq!(server.isolation()["restorable_backup_id"], ID);
    assert_eq!(server.rollback(ID, "manual")["restored"], true);
    assert!(!server.dropin().exists());
    let state = server.isolation();
    assert_eq!(state["restorable_backup_id"], Value::Null);
    assert_eq!(state["restored_backup_ids"], serde_json::json!([LATER, ID]));
}
