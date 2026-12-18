//! Immutable remote POSIX/Python3 scripts for Debian systemd sing-box
//! (`-c /etc/sing-box/config.json` or `-D /var/lib/sing-box -C /etc/sing-box`
//! with a single `config.json`) read-only audit, leaf cert SHA-256 fetch,
//! strictly additive reversible `90-nodalroute-hardening.conf` drop-in, and
//! locked server-side timed rollback.
//!
//! Security & correctness invariants:
//! - Never print passwords, users[].password, obfs.password, clash_api.secret,
//!   or private key file contents.
//! - Never touch firewall rules, sshd config, credentials, config.json permissions,
//!   existing drop-ins, other services, or upgrades.
//! - Fixed trusted paths only; never interpolate paths or content from JSON.
//! - Explicit step-by-step exit code checks (never `if ! func` under `set -e`).
//! - Exclusive flock mutex + state_digest re-verification + timer readiness check
//!   before writing `90-nodalroute-hardening.conf`.
//! - Rollback never stops an already-running rollback service and never misreports success.

pub const SINGBOX_UNIT_NAME: &str = "sing-box.service";
pub const SINGBOX_CONFIG_DIR: &str = "/etc/sing-box";
pub const SINGBOX_CONFIG_PATH: &str = "/etc/sing-box/config.json";
pub const DROPIN_DIR: &str = "/etc/systemd/system/sing-box.service.d";
pub const DROPIN_FILENAME: &str = "90-nodalroute-hardening.conf";
pub const DROPIN_FULL_PATH: &str =
    "/etc/systemd/system/sing-box.service.d/90-nodalroute-hardening.conf";
pub const BACKUP_ROOT: &str = "/var/backups/nodalroute-sing-box";
pub const LOCK_FILE: &str = "/run/nodalroute-sing-box.lock";

/// Read-only audit script.
/// Invocation: `sh -s -- audit <protocol> <port>`
/// Output: single whitelisted JSON object on stdout. Never emits passwords or private keys.
pub const AUDIT_SCRIPT: &str = r#"set -eu
export LC_ALL=C
MODE="${1:-}"
PROTO="${2:-}"
PORT="${3:-0}"
[ "$MODE" = "audit" ] || { echo "invalid mode" >&2; exit 2; }

if ! command -v python3 >/dev/null 2>&1; then
  echo "python3_required" >&2
  exit 3
fi

SUDO_PREFIX=""
CAN_PRIV=0
if [ "$(id -u)" -eq 0 ]; then
  CAN_PRIV=1
elif command -v sudo >/dev/null 2>&1 && sudo -n true >/dev/null 2>&1; then
  SUDO_PREFIX="sudo -n"
  CAN_PRIV=1
fi

export NR_PROTO="$PROTO"
export NR_PORT="$PORT"
export NR_CAN_PRIV="$CAN_PRIV"
export NR_SUDO="$SUDO_PREFIX"

python3 - <<'PY'
import grp
import hashlib
import json
import os
import pwd
import re
import shlex
import shutil
import stat
import subprocess
from datetime import datetime, timezone

PROTO = os.environ.get("NR_PROTO", "")
PORT = int(os.environ.get("NR_PORT", "0") or "0")
CAN_PRIV = os.environ.get("NR_CAN_PRIV", "0") == "1"
SUDO = os.environ.get("NR_SUDO", "").split() if os.environ.get("NR_SUDO") else []
CFG_DIR = "/etc/sing-box"
CFG_PATH = "/etc/sing-box/config.json"
STATE_DIR = "/var/lib/sing-box"
DROPIN_PATH = "/etc/systemd/system/sing-box.service.d/90-nodalroute-hardening.conf"
BACKUP_ROOT = "/var/backups/nodalroute-sing-box"

PURE_HARDENING_VALUES = {
    "NoNewPrivileges": {"yes", "true", "1"},
    "ProtectSystem": {"strict", "full", "yes", "true"},
    "ProtectHome": {"yes", "true", "read-only"},
    "PrivateTmp": {"yes", "true", "1"},
    "PrivateDevices": {"yes", "true", "1"},
    "ProtectKernelTunables": {"yes", "true", "1"},
    "ProtectKernelModules": {"yes", "true", "1"},
    "ProtectKernelLogs": {"yes", "true", "1"},
    "ProtectControlGroups": {"yes", "true", "1"},
    "RestrictSUIDSGID": {"yes", "true", "1"},
    "LockPersonality": {"yes", "true", "1"},
    "RestrictNamespaces": {"yes", "true", "1"},
    "SystemCallArchitectures": {"native"},
    "UMask": {"0077", "0027", "077", "027"},
    "CapabilityBoundingSet": {"", "CAP_NET_BIND_SERVICE"},
    "AmbientCapabilities": {""},
}

def run(cmd, timeout=6, use_sudo=False):
    full = (SUDO + cmd) if (use_sudo and SUDO) else cmd
    try:
        p = subprocess.run(full, capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout, p.stderr
    except Exception:
        return -1, "", ""

def read_file_bytes(path, max_bytes=2 * 1024 * 1024):
    try:
        with open(path, "rb") as f:
            return f.read(max_bytes)
    except Exception:
        if CAN_PRIV:
            rc, out, _ = run(["cat", path], use_sudo=True)
            if rc == 0:
                return out.encode("utf-8", errors="replace")[:max_bytes]
    return None

def read_os_release():
    os_id = ""
    os_pretty = ""
    try:
        with open("/etc/os-release", "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.strip()
                if line.startswith("ID="):
                    os_id = line.split("=", 1)[1].strip().strip('"').lower()
                elif line.startswith("PRETTY_NAME="):
                    os_pretty = line.split("=", 1)[1].strip().strip('"')
    except Exception:
        pass
    return os_id, os_pretty, (os_id == "debian")

def stat_file(role, path):
    entry = {
        "role": role,
        "path": path,
        "exists": False,
        "mode_octal": None,
        "owner": None,
        "group": None,
        "world_readable": False,
        "world_writable": False,
        "group_writable": False,
    }
    if not path:
        return entry
    try:
        st = os.lstat(path)
        mode = stat.S_IMODE(st.st_mode)
        entry["exists"] = True
        entry["mode_octal"] = f"{mode:04o}"
        try:
            entry["owner"] = pwd.getpwuid(st.st_uid).pw_name
        except Exception:
            entry["owner"] = str(st.st_uid)
        try:
            entry["group"] = grp.getgrgid(st.st_gid).gr_name
        except Exception:
            entry["group"] = str(st.st_gid)
        entry["world_readable"] = bool(mode & 0o004)
        entry["world_writable"] = bool(mode & 0o002)
        entry["group_writable"] = bool(mode & 0o020)
    except Exception:
        if CAN_PRIV:
            rc, out, _ = run(["stat", "-c", "%a %U %G", path], use_sudo=True)
            if rc == 0 and out.strip():
                parts = out.strip().split()
                if len(parts) >= 3:
                    try:
                        m = int(parts[0], 8)
                        entry["exists"] = True
                        entry["mode_octal"] = f"{m:04o}"
                        entry["owner"] = parts[1]
                        entry["group"] = parts[2]
                        entry["world_readable"] = bool(m & 0o004)
                        entry["world_writable"] = bool(m & 0o002)
                        entry["group_writable"] = bool(m & 0o020)
                    except Exception:
                        pass
    return entry

def parse_exec_start(exec_start_raw):
    # systemctl show ExecStart format: { path=/usr/bin/sing-box ; argv[]=/usr/bin/sing-box -D ... ; ... }
    argv = []
    m_argv = re.search(r"argv\[\]=([^;\}]+)", exec_start_raw)
    if m_argv:
        try:
            argv = shlex.split(m_argv.group(1).strip())
        except Exception:
            argv = m_argv.group(1).strip().split()
    bin_path = None
    m_bin = re.search(r"path=([^;\s\}]+)", exec_start_raw)
    if m_bin:
        bin_path = m_bin.group(1)
    elif argv:
        bin_path = argv[0]

    c_vals = []
    C_vals = []
    D_vals = []
    i = 1
    while i < len(argv):
        tok = argv[i]
        if tok in ("-c", "--config") and i + 1 < len(argv):
            c_vals.append(argv[i + 1].rstrip("/"))
            i += 2
        elif tok.startswith("--config="):
            c_vals.append(tok.split("=", 1)[1].rstrip("/"))
            i += 1
        elif tok in ("-C", "--config-directory") and i + 1 < len(argv):
            C_vals.append(argv[i + 1].rstrip("/"))
            i += 2
        elif tok.startswith("--config-directory="):
            C_vals.append(tok.split("=", 1)[1].rstrip("/"))
            i += 1
        elif tok in ("-D", "--directory") and i + 1 < len(argv):
            D_vals.append(argv[i + 1].rstrip("/"))
            i += 2
        elif tok.startswith("--directory="):
            D_vals.append(tok.split("=", 1)[1].rstrip("/"))
            i += 1
        else:
            i += 1

    valid_d = (len(D_vals) == 0) or (len(D_vals) == 1 and D_vals[0] == STATE_DIR)
    has_d = (len(D_vals) == 1 and D_vals[0] == STATE_DIR)
    if not valid_d:
        return bin_path, "unsupported", False
    if len(c_vals) == 1 and len(C_vals) == 0 and c_vals[0] == CFG_PATH:
        return bin_path, "single_file", has_d
    if len(C_vals) == 1 and len(c_vals) == 0 and C_vals[0] == CFG_DIR:
        return bin_path, "config_dir_single_json", has_d
    return bin_path, "unsupported", has_d

def list_cfg_dir_json():
    found = []
    walk_err = False
    def _on_err(_e):
        nonlocal walk_err
        walk_err = True
    try:
        for root, _, files in os.walk(CFG_DIR, followlinks=False, onerror=_on_err):
            for name in files:
                if name.lower().endswith(".json"):
                    found.append(os.path.join(root, name))
    except Exception:
        walk_err = True
    if walk_err and CAN_PRIV:
        rc, out, _ = run(["find", CFG_DIR, "-type", "f", "-iname", "*.json"], use_sudo=True)
        if rc == 0:
            found = [l.strip() for l in out.splitlines() if l.strip()]
    return sorted(set(found))

def inspect_dropin(path):
    max_bytes = 65536
    raw = read_file_bytes(path, max_bytes + 1)
    if raw is None:
        return {
            "path": path,
            "compatible_pure_hardening": False,
            "directives": [],
            "rejected_reason": "unreadable_dropin",
        }
    if len(raw) > max_bytes:
        return {
            "path": path,
            "compatible_pure_hardening": False,
            "directives": [],
            "rejected_reason": "oversized_dropin",
        }
    if b"\x00" in raw:
        return {
            "path": path,
            "compatible_pure_hardening": False,
            "directives": [],
            "rejected_reason": "invalid_dropin_encoding",
        }
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return {
            "path": path,
            "compatible_pure_hardening": False,
            "directives": [],
            "rejected_reason": "invalid_dropin_encoding",
        }
    section = None
    directives = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith(chr(35)) or line.startswith(";"):
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1].strip()
            if section != "Service":
                return {
                    "path": path,
                    "compatible_pure_hardening": False,
                    "directives": directives[:32],
                    "rejected_reason": f"disallowed_section:{section[:32]}",
                }
            continue
        if section != "Service" or "=" not in line:
            return {
                "path": path,
                "compatible_pure_hardening": False,
                "directives": directives[:32],
                "rejected_reason": "invalid_ini_line",
            }
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip()
        allowed = PURE_HARDENING_VALUES.get(key)
        if allowed is None:
            return {
                "path": path,
                "compatible_pure_hardening": False,
                "directives": directives[:32],
                "rejected_reason": f"non_hardening_directive:{key[:40]}",
            }
        norm_val = (
            val if key in ("CapabilityBoundingSet", "AmbientCapabilities") else val.lower()
        )
        if norm_val not in allowed:
            return {
                "path": path,
                "compatible_pure_hardening": False,
                "directives": directives[:32],
                "rejected_reason": f"disallowed_value:{key[:40]}",
            }
        directives.append(f"{key}={val}")
    return {
        "path": path,
        "compatible_pure_hardening": True,
        "directives": directives[:32],
        "rejected_reason": None,
    }

os_id, os_pretty, is_debian = read_os_release()

systemd_available = shutil.which("systemctl") is not None and os.path.isdir("/run/systemd/system")
unit_props = {}
other_units = []
if systemd_available:
    props = [
        "LoadState", "ActiveState", "SubState", "FragmentPath", "DropInPaths",
        "ExecStart", "User", "Group", "MainPID", "NoNewPrivileges", "ProtectSystem",
        "ProtectHome", "PrivateTmp", "PrivateDevices", "ProtectKernelTunables",
        "ProtectKernelModules", "ProtectKernelLogs", "ProtectControlGroups",
        "RestrictSUIDSGID", "LockPersonality", "RestrictNamespaces",
        "SystemCallArchitectures", "UMask", "CapabilityBoundingSet",
    ]
    rc, out, _ = run(["systemctl", "show", "sing-box.service", "--no-pager"] + [f"-p{p}" for p in props])
    if rc == 0:
        for line in out.splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                unit_props[k] = v.strip()
    rc_u, out_u, _ = run(["systemctl", "list-units", "--type=service", "--all", "--no-legend", "--no-pager", "sing-box*"])
    if rc_u == 0:
        for line in out_u.splitlines():
            cleaned = line.lstrip().lstrip("●*").strip()
            parts = cleaned.split()
            if parts:
                uname = parts[0]
                if uname and uname != "sing-box.service" and uname not in other_units:
                    other_units.append(uname)

exec_start = unit_props.get("ExecStart", "")
bin_path, config_mode, has_state_dir_flag = parse_exec_start(exec_start)
if not bin_path:
    bin_path = shutil.which("sing-box")

dropin_paths = sorted([p for p in unit_props.get("DropInPaths", "").split() if p])
dropin_details = []
for dp in dropin_paths[:16]:
    if dp == DROPIN_PATH or dp.startswith("/usr/lib/systemd/system/") or dp.startswith("/lib/systemd/system/"):
        continue
    dropin_details.append(inspect_dropin(dp))

json_files = list_cfg_dir_json()
extra_json = [p for p in json_files if p != CFG_PATH]

cfg_bytes = read_file_bytes(CFG_PATH)
cfg_exists = cfg_bytes is not None
single_file = (
    cfg_exists
    and (
        config_mode == "single_file"
        or (config_mode == "config_dir_single_json" and len(extra_json) == 0)
    )
)

# Canonical state digest for apply-time drift verification (exact match with apply script)
h = hashlib.sha256()
h.update(b"exec:")
h.update(exec_start.encode("utf-8", errors="replace"))
h.update(b"\0cfg:")
h.update(cfg_bytes or b"")
h.update(b"\0jsons:")
h.update("\n".join(json_files).encode("utf-8", errors="replace"))
frag = unit_props.get("FragmentPath") or ""
if frag:
    h.update(b"\0frag:")
    h.update(frag.encode("utf-8", errors="replace"))
    h.update(b"\0")
    h.update(read_file_bytes(frag, 65536) or b"")
for dp in dropin_paths:
    h.update(b"\0dropin:")
    h.update(dp.encode("utf-8", errors="replace"))
    h.update(b"\0")
    h.update(read_file_bytes(dp, 65536) or b"")
state_digest = h.hexdigest()

sb_version = None
if bin_path:
    rc_v, out_v, _ = run([bin_path, "version"])
    if rc_v == 0 and out_v.strip():
        sb_version = out_v.splitlines()[0].strip()[:120]

svc_user = unit_props.get("User") or None
svc_group = unit_props.get("Group") or None
main_pid = unit_props.get("MainPID", "0")
if not svc_user and main_pid.isdigit() and int(main_pid) > 0:
    rc_ps, out_ps, _ = run(["ps", "-p", main_pid, "-o", "user=,group="])
    if rc_ps == 0 and out_ps.strip():
        parts = out_ps.strip().split()
        if parts:
            svc_user = parts[0]
        if len(parts) > 1:
            svc_group = parts[1]
runs_as_root = (svc_user in (None, "", "root", "0"))

def parse_bool_prop(val):
    if val in ("yes", "true", "1"):
        return True
    if val in ("no", "false", "0"):
        return False
    return None

backup_count = 0
latest_backup = None
backup_entries = None
if os.path.isdir(BACKUP_ROOT):
    try:
        backup_entries = sorted([d for d in os.listdir(BACKUP_ROOT) if re.match(r"^[A-Za-z0-9_-]{8,64}$", d)])
    except Exception:
        backup_entries = None
if backup_entries is None and CAN_PRIV:
    rc_b, out_b, _ = run(["ls", "-1", BACKUP_ROOT], use_sudo=True)
    if rc_b == 0:
        backup_entries = sorted([d.strip() for d in out_b.splitlines() if re.match(r"^[A-Za-z0-9_-]{8,64}$", d.strip())])
if backup_entries:
    backup_count = len(backup_entries)
    latest_backup = backup_entries[-1]

cfg_obj = None
if cfg_bytes is not None:
    try:
        cfg_obj = json.loads(cfg_bytes.decode("utf-8"))
    except Exception:
        cfg_obj = None

matched_inbound = None
all_inbounds = []
tls_summary = {
    "applicable": (PROTO == "hysteria2"),
    "enabled": None,
    "cert_path": None,
    "key_path_configured": False,
    "leaf_sha256": None,
    "spki_sha256_b64": None,
    "subject_cn": None,
    "san_dns_names": [],
    "not_before": None,
    "not_after": None,
    "days_until_expiry": None,
    "self_signed": None,
    "is_ca": None,
}
auth_summary = {
    "protocol": PROTO if PROTO in ("shadowsocks", "hysteria2") else "unsupported",
    "ss_method": None,
    "ss_2022_enabled": None,
    "user_count": None,
    "salamander_enabled": None,
    "password_present": False,
    "password_length_ok": None,
    "weak_findings": [],
}
key_path_for_stat = None
cert_path_for_stat = None
clash_api_enabled = False
clash_api_listen = None
clash_api_has_secret = None
clash_api_exposed = False

def is_trusted_cert_path(p):
    if not isinstance(p, str):
        return False
    p = p.strip()
    if not p.startswith("/") or ".." in p.split("/") or len(p) > 200:
        return False
    return p.startswith("/etc/sing-box/") or p.startswith("/etc/letsencrypt/") or p.startswith("/etc/ssl/")

if isinstance(cfg_obj, dict):
    exp = cfg_obj.get("experimental") or {}
    capi = exp.get("clash_api") if isinstance(exp, dict) else None
    if isinstance(capi, dict) and capi.get("external_controller"):
        clash_api_enabled = True
        ctrl = str(capi.get("external_controller", "")).strip()
        clash_api_listen = ctrl[:80]
        sec = capi.get("secret")
        clash_api_has_secret = bool(isinstance(sec, str) and len(sec.strip()) > 0)
        host_part = ctrl.rsplit(":", 1)[0].strip("[]") if ":" in ctrl else ctrl
        clash_api_exposed = host_part not in ("127.0.0.1", "::1", "localhost")

    inbounds = cfg_obj.get("inbounds") or []
    if isinstance(inbounds, list):
        for ib in inbounds[:32]:
            if not isinstance(ib, dict):
                continue
            itype = str(ib.get("type", "")).lower()
            iport = ib.get("listen_port")
            if isinstance(iport, int) and iport > 0:
                pfam = "udp" if itype == "hysteria2" else ("tcp" if str(ib.get("network", "")).lower() == "tcp" else "tcp_udp")
                all_inbounds.append({
                    "inbound_type": itype[:32],
                    "tag": str(ib.get("tag", ""))[:64] or None,
                    "listen_port": iport,
                    "protocol_family": pfam,
                })
        candidates = []
        for ib in inbounds:
            if not isinstance(ib, dict):
                continue
            itype = str(ib.get("type", "")).lower()
            iport = ib.get("listen_port")
            if itype == PROTO and isinstance(iport, int) and (PORT == 0 or iport == PORT):
                candidates.append(ib)
        if not candidates and PORT > 0:
            for ib in inbounds:
                if isinstance(ib, dict) and str(ib.get("type", "")).lower() == PROTO:
                    candidates.append(ib)
        if candidates:
            ib = candidates[0]
            itype = str(ib.get("type", "")).lower()
            listen = str(ib.get("listen", "::"))
            lport = int(ib.get("listen_port", 0) or 0)
            if itype == "shadowsocks":
                method = str(ib.get("method", "")).strip()
                is_2022 = method.lower().startswith("2022-blake3-")
                pw = ib.get("password")
                users = ib.get("users")
                pw_ok = False
                pw_present = False
                user_count = None
                if isinstance(users, list) and len(users) > 0:
                    user_count = len(users)
                    pws = [u.get("password") for u in users if isinstance(u, dict) and isinstance(u.get("password"), str) and u.get("password")]
                    pw_present = len(pws) == len(users) and (not isinstance(pw, str) or len(pw) > 0)
                    pw_ok = pw_present and all(len(p) >= 16 for p in pws)
                elif isinstance(pw, str) and len(pw) > 0:
                    user_count = 1
                    pw_present = True
                    pw_ok = len(pw) >= 16
                matched_inbound = {
                    "inbound_type": "shadowsocks",
                    "tag": str(ib.get("tag", ""))[:64] or None,
                    "listen": listen[:64],
                    "listen_port": lport,
                    "protocol_family": "tcp" if str(ib.get("network", "")).lower() == "tcp" else "tcp_udp",
                    "ss_method": method[:64] or None,
                    "is_ss_2022": is_2022,
                    "has_salamander_obfs": None,
                    "has_masquerade": None,
                }
                auth_summary["protocol"] = "shadowsocks"
                auth_summary["ss_method"] = method[:64] or None
                auth_summary["ss_2022_enabled"] = is_2022
                auth_summary["user_count"] = user_count
                auth_summary["password_present"] = pw_present
                auth_summary["password_length_ok"] = pw_ok
                if not is_2022:
                    auth_summary["weak_findings"].append("non_2022_shadowsocks_cipher")
                if not pw_ok:
                    auth_summary["weak_findings"].append("short_or_missing_password")
            elif itype == "hysteria2":
                obfs = ib.get("obfs")
                has_sal = isinstance(obfs, dict) and str(obfs.get("type", "")).lower() == "salamander" and bool(obfs.get("password"))
                masq = bool(ib.get("masquerade"))
                users = ib.get("users")
                pw_present = False
                pw_ok = False
                user_count = 0
                if isinstance(users, list) and len(users) > 0:
                    user_count = len(users)
                    pws = [u.get("password") for u in users if isinstance(u, dict) and isinstance(u.get("password"), str) and u.get("password")]
                    pw_present = len(pws) == len(users)
                    pw_ok = pw_present and all(len(p) >= 16 for p in pws)
                matched_inbound = {
                    "inbound_type": "hysteria2",
                    "tag": str(ib.get("tag", ""))[:64] or None,
                    "listen": listen[:64],
                    "listen_port": lport,
                    "protocol_family": "udp",
                    "ss_method": None,
                    "is_ss_2022": None,
                    "has_salamander_obfs": has_sal,
                    "has_masquerade": masq,
                }
                auth_summary["protocol"] = "hysteria2"
                auth_summary["user_count"] = user_count
                auth_summary["salamander_enabled"] = has_sal
                auth_summary["password_present"] = pw_present
                auth_summary["password_length_ok"] = pw_ok
                if not pw_ok:
                    auth_summary["weak_findings"].append("short_or_missing_password")
                tls = ib.get("tls")
                if isinstance(tls, dict):
                    tls_summary["enabled"] = bool(tls.get("enabled"))
                    cpath = tls.get("certificate_path")
                    kpath = tls.get("key_path")
                    if isinstance(cpath, str) and cpath.strip():
                        cert_path_for_stat = cpath.strip()
                        tls_summary["cert_path"] = cert_path_for_stat
                    if isinstance(kpath, str) and kpath.strip():
                        key_path_for_stat = kpath.strip()
                        tls_summary["key_path_configured"] = True

if tls_summary["applicable"] and cert_path_for_stat and is_trusted_cert_path(cert_path_for_stat) and shutil.which("openssl"):
    rc_fp, out_fp, _ = run(["openssl", "x509", "-in", cert_path_for_stat, "-noout", "-fingerprint", "-sha256"], use_sudo=CAN_PRIV)
    if rc_fp == 0 and "=" in out_fp:
        tls_summary["leaf_sha256"] = out_fp.split("=", 1)[1].strip().replace(":", "").lower()
    rc_pk, out_pk, _ = run(["sh", "-c", 'openssl x509 -in "$1" -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | openssl enc -base64', "sh", cert_path_for_stat], use_sudo=CAN_PRIV)
    if rc_pk == 0 and out_pk.strip():
        tls_summary["spki_sha256_b64"] = out_pk.strip().splitlines()[0]
    rc_meta, out_meta, _ = run(["openssl", "x509", "-in", cert_path_for_stat, "-noout", "-subject", "-issuer", "-dates", "-ext", "subjectAltName,basicConstraints"], use_sudo=CAN_PRIV)
    if rc_meta == 0:
        subj = ""
        iss = ""
        for line in out_meta.splitlines():
            s = line.strip()
            if s.startswith("subject="):
                subj = s[len("subject="):].strip()
                m_cn = re.search(r"CN\s*=\s*([^,/]+)", subj)
                if m_cn:
                    tls_summary["subject_cn"] = m_cn.group(1).strip()[:120]
            elif s.startswith("issuer="):
                iss = s[len("issuer="):].strip()
            elif s.startswith("notBefore="):
                tls_summary["not_before"] = s[len("notBefore="):].strip()
            elif s.startswith("notAfter="):
                na = s[len("notAfter="):].strip()
                tls_summary["not_after"] = na
                try:
                    dt = datetime.strptime(na, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                    tls_summary["days_until_expiry"] = int((dt - datetime.now(timezone.utc)).total_seconds() // 86400)
                except Exception:
                    pass
            elif "DNS:" in s:
                for dns in re.findall(r"DNS:([^,\s]+)", s):
                    if len(tls_summary["san_dns_names"]) < 16:
                        tls_summary["san_dns_names"].append(dns[:120])
            elif "CA:TRUE" in s:
                tls_summary["is_ca"] = True
            elif "CA:FALSE" in s and tls_summary["is_ca"] is None:
                tls_summary["is_ca"] = False
        if subj and iss:
            tls_summary["self_signed"] = (subj == iss)

fw = {"backend": "unknown", "active": None, "default_incoming": None, "note": None}
if shutil.which("ufw"):
    rc_f, out_f, _ = run(["ufw", "status", "verbose"], use_sudo=CAN_PRIV)
    if rc_f == 0:
        fw["backend"] = "ufw"
        if "Status: active" in out_f:
            fw["active"] = True
            m_def = re.search(r"Default:\s*([a-z]+)\s*\(incoming\)", out_f)
            if m_def:
                fw["default_incoming"] = m_def.group(1)
        elif "Status: inactive" in out_f:
            fw["active"] = False
elif shutil.which("nft"):
    rc_f, out_f, _ = run(["nft", "list", "ruleset"], use_sudo=CAN_PRIV)
    if rc_f == 0:
        fw["backend"] = "nftables"
        fw["active"] = bool(out_f.strip())
        if "policy drop" in out_f:
            fw["default_incoming"] = "drop"
        elif "policy accept" in out_f:
            fw["default_incoming"] = "accept"
elif shutil.which("iptables"):
    rc_f, out_f, _ = run(["iptables", "-S", "INPUT"], use_sudo=CAN_PRIV)
    if rc_f == 0:
        fw["backend"] = "iptables"
        fw["active"] = ("-P INPUT DROP" in out_f or "-P INPUT REJECT" in out_f or len(out_f.splitlines()) > 1)
        if "-P INPUT DROP" in out_f:
            fw["default_incoming"] = "drop"
        elif "-P INPUT ACCEPT" in out_f:
            fw["default_incoming"] = "accept"

listening = []
if shutil.which("ss"):
    rc_s, out_s, _ = run(["ss", "-H", "-tulnp"], use_sudo=CAN_PRIV)
    if rc_s != 0:
        rc_s, out_s, _ = run(["ss", "-H", "-tuln"])
    if rc_s == 0:
        for line in out_s.splitlines():
            cols = line.split()
            if len(cols) < 5:
                continue
            proto = cols[0].lower()
            local = cols[4]
            if ":" not in local:
                continue
            addr, port_s = local.rsplit(":", 1)
            addr = addr.strip("[]")
            if not port_s.isdigit():
                continue
            pnum = int(port_s)
            is_sb = "sing-box" in line
            if not is_sb and pnum != PORT:
                continue
            is_lb = addr in ("127.0.0.1", "::1", "localhost")
            if len(listening) < 32:
                listening.append({
                    "proto": proto[:12],
                    "bind_addr": addr[:64],
                    "port": pnum,
                    "is_loopback": is_lb,
                    "process_matches_singbox": is_sb,
                })

perms = [stat_file("config", CFG_PATH)]
if cert_path_for_stat:
    perms.append(stat_file("tls_certificate", cert_path_for_stat))
if key_path_for_stat:
    perms.append(stat_file("tls_private_key", key_path_for_stat))

result = {
    "deployment": {
        "os_id": os_id,
        "os_pretty": os_pretty[:120],
        "is_debian": is_debian,
        "systemd_available": systemd_available,
        "unit_name": "sing-box.service",
        "unit_load_state": unit_props.get("LoadState", "unknown"),
        "unit_active_state": unit_props.get("ActiveState", "unknown"),
        "unit_sub_state": unit_props.get("SubState", "unknown"),
        "unit_fragment_path": unit_props.get("FragmentPath") or None,
        "unit_dropins": dropin_paths[:16],
        "dropin_details": dropin_details[:16],
        "config_path": CFG_PATH,
        "config_exists": cfg_exists,
        "config_mode": config_mode,
        "has_state_dir_flag": has_state_dir_flag,
        "config_dir_extra_json": extra_json[:16],
        "single_file_deployment": single_file,
        "other_singbox_units": other_units[:16],
        "exec_start_summary": exec_start[:200] if exec_start else None,
        "state_digest": state_digest,
        "can_privilege_escalate": CAN_PRIV,
    },
    "version": {
        "sing_box_version": sb_version,
        "binary_path": bin_path,
    },
    "isolation": {
        "service_user": svc_user,
        "service_group": svc_group,
        "runs_as_root": runs_as_root,
        "no_new_privileges": parse_bool_prop(unit_props.get("NoNewPrivileges", "")),
        "protect_system": unit_props.get("ProtectSystem") or None,
        "protect_home": unit_props.get("ProtectHome") or None,
        "private_tmp": parse_bool_prop(unit_props.get("PrivateTmp", "")),
        "private_devices": parse_bool_prop(unit_props.get("PrivateDevices", "")),
        "protect_kernel_tunables": parse_bool_prop(unit_props.get("ProtectKernelTunables", "")),
        "protect_kernel_modules": parse_bool_prop(unit_props.get("ProtectKernelModules", "")),
        "protect_kernel_logs": parse_bool_prop(unit_props.get("ProtectKernelLogs", "")),
        "protect_control_groups": parse_bool_prop(unit_props.get("ProtectControlGroups", "")),
        "restrict_suid_sgid": parse_bool_prop(unit_props.get("RestrictSUIDSGID", "")),
        "lock_personality": parse_bool_prop(unit_props.get("LockPersonality", "")),
        "restrict_namespaces": parse_bool_prop(unit_props.get("RestrictNamespaces", "")),
        "system_call_architectures": (unit_props.get("SystemCallArchitectures") or "")[:64] or None,
        "umask": (unit_props.get("UMask") or "")[:16] or None,
        "capability_bounding_set": (unit_props.get("CapabilityBoundingSet") or "")[:160] or None,
        "nodalroute_dropin_present": (DROPIN_PATH in dropin_paths) or os.path.isfile(DROPIN_PATH),
        "nodalroute_backup_count": backup_count,
        "latest_backup_id": latest_backup,
    },
    "permissions": perms,
    "firewall": fw,
    "listeners": {
        "matched_inbound": matched_inbound,
        "all_inbounds": all_inbounds,
        "listening_ports": listening,
        "clash_api_enabled": clash_api_enabled,
        "clash_api_listen": clash_api_listen,
        "clash_api_has_secret": clash_api_has_secret,
        "clash_api_exposed_externally": clash_api_exposed,
    },
    "tls": tls_summary,
    "auth": auth_summary,
}
print(json.dumps(result, ensure_ascii=False))
PY
"#;

/// Read-only Hysteria2 leaf certificate SHA-256 fetch script.
/// Invocation: `sh -s -- cert-fetch <port>`
/// Strictly reads ONLY the public certificate file inside trusted config/cert dirs.
pub const CERT_FETCH_SCRIPT: &str = r#"set -eu
export LC_ALL=C
MODE="${1:-}"
PORT="${2:-0}"
[ "$MODE" = "cert-fetch" ] || { echo "invalid mode" >&2; exit 2; }

SUDO_PREFIX=""
if [ "$(id -u)" -ne 0 ] && command -v sudo >/dev/null 2>&1 && sudo -n true >/dev/null 2>&1; then
  SUDO_PREFIX="sudo -n"
fi
export NR_PORT="$PORT"
export NR_SUDO="$SUDO_PREFIX"

python3 - <<'PY'
import json, os, re, subprocess
from datetime import datetime, timezone

PORT = int(os.environ.get("NR_PORT", "0") or "0")
SUDO = os.environ.get("NR_SUDO", "").split() if os.environ.get("NR_SUDO") else []
CFG_PATH = "/etc/sing-box/config.json"

def run(cmd, use_sudo=False):
    full = (SUDO + cmd) if (use_sudo and SUDO) else cmd
    p = subprocess.run(full, capture_output=True, text=True, timeout=6)
    return p.returncode, p.stdout, p.stderr

def is_trusted_cert_path(p):
    if not isinstance(p, str):
        return False
    p = p.strip()
    if not p.startswith("/") or ".." in p.split("/") or len(p) > 200:
        return False
    return p.startswith("/etc/sing-box/") or p.startswith("/etc/letsencrypt/") or p.startswith("/etc/ssl/")

raw = None
try:
    with open(CFG_PATH, "r", encoding="utf-8") as f:
        raw = f.read(2 * 1024 * 1024)
except Exception:
    rc, out, _ = run(["cat", CFG_PATH], use_sudo=True)
    if rc == 0:
        raw = out[:2 * 1024 * 1024]

if not raw:
    raise SystemExit("config_unreadable")

cfg = json.loads(raw)
inbounds = cfg.get("inbounds") or []
target = None
for ib in inbounds:
    if isinstance(ib, dict) and str(ib.get("type", "")).lower() == "hysteria2":
        if PORT == 0 or ib.get("listen_port") == PORT:
            target = ib
            break
if not target:
    raise SystemExit("hysteria2_inbound_not_found")

tls = target.get("tls") or {}
cpath = tls.get("certificate_path") if isinstance(tls, dict) else None
if not is_trusted_cert_path(cpath):
    raise SystemExit("untrusted_or_missing_certificate_path")
cpath = cpath.strip()

rc_fp, out_fp, _ = run(["openssl", "x509", "-in", cpath, "-noout", "-fingerprint", "-sha256"], use_sudo=True)
if rc_fp != 0 or "=" not in out_fp:
    raise SystemExit("openssl_fingerprint_failed")
leaf_sha256 = out_fp.split("=", 1)[1].strip().replace(":", "").lower()

spki = None
rc_pk, out_pk, _ = run(["sh", "-c", 'openssl x509 -in "$1" -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | openssl enc -base64', "sh", cpath], use_sudo=True)
if rc_pk == 0 and out_pk.strip():
    spki = out_pk.strip().splitlines()[0]

subject_cn = None
not_after = None
days_left = None
rc_m, out_m, _ = run(["openssl", "x509", "-in", cpath, "-noout", "-subject", "-dates"], use_sudo=True)
if rc_m == 0:
    for line in out_m.splitlines():
        s = line.strip()
        if s.startswith("subject="):
            m = re.search(r"CN\s*=\s*([^,/]+)", s)
            if m:
                subject_cn = m.group(1).strip()[:120]
        elif s.startswith("notAfter="):
            not_after = s[len("notAfter="):].strip()
            try:
                dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                days_left = int((dt - datetime.now(timezone.utc)).total_seconds() // 86400)
            except Exception:
                pass

print(json.dumps({
    "cert_path": cpath,
    "leaf_sha256": leaf_sha256,
    "spki_sha256_b64": spki,
    "subject_cn": subject_cn,
    "not_after": not_after,
    "days_until_expiry": days_left,
}, ensure_ascii=False))
PY
"#;

/// Strictly validates that every line of a generated `90-nodalroute-hardening.conf`
/// belongs to the fixed additive-hardening allowlist (never expands permissions,
/// never interpolates JSON paths, never contains heredoc delimiters).
pub fn validate_generated_dropin(dropin_content: &str) -> Result<(), &'static str> {
    const ALLOWED_LINES: &[&str] = &[
        "# Managed by NodalRoute (minimal reversible security drop-in for sing-box.service)",
        "[Service]",
        "NoNewPrivileges=yes",
        "PrivateTmp=yes",
        "PrivateDevices=yes",
        "ProtectHome=yes",
        "ProtectSystem=strict",
        "ProtectKernelTunables=yes",
        "ProtectKernelModules=yes",
        "ProtectKernelLogs=yes",
        "ProtectControlGroups=yes",
        "RestrictSUIDSGID=yes",
        "LockPersonality=yes",
        "RestrictNamespaces=yes",
        "SystemCallArchitectures=native",
        "UMask=0077",
    ];
    if dropin_content.is_empty() || !dropin_content.ends_with('\n') {
        return Err("invalid_dropin_format");
    }
    for line in dropin_content.lines() {
        if !ALLOWED_LINES.contains(&line) {
            return Err("disallowed_dropin_line");
        }
    }
    Ok(())
}

/// Builds the locked, step-checked hardening apply script for `90-nodalroute-hardening.conf` ONLY.
/// Never touches `config.json` permissions, existing drop-ins, firewall, SSH, or credentials.
/// Invocation: `sh -s -- apply <backup_id> <rollback_window_secs> <check_mode> <expected_state_digest>`
/// `<check_mode>` is one of fixed tokens: `file` | `file_d` | `dir` | `dir_d`.
pub fn build_hardening_apply_script(dropin_content: &str) -> String {
    assert!(
        validate_generated_dropin(dropin_content).is_ok(),
        "dropin_content must pass strict static allowlist"
    );
    format!(
        r#"set -u
export LC_ALL=C

if [ "$(id -u)" -ne 0 ]; then
  if command -v sudo >/dev/null 2>&1 && sudo -n true >/dev/null 2>&1; then
    exec sudo -n /bin/sh -s -- "$@" <<'NRSUDOEOF'
set -u
export LC_ALL=C
MODE="${{1:-}}"
BACKUP_ID="${{2:-}}"
ROLLBACK_SECS="${{3:-90}}"
CHECK_MODE="${{4:-}}"
EXPECTED_DIGEST="${{5:-}}"

[ "$MODE" = "apply" ] || {{ echo "invalid_mode" >&2; exit 2; }}
case "$BACKUP_ID" in
  ""|*[!A-Za-z0-9_-]*) echo "invalid_backup_id" >&2; exit 2 ;;
esac
case "$ROLLBACK_SECS" in
  ""|*[!0-9]*) echo "invalid_rollback_secs" >&2; exit 2 ;;
esac
case "$CHECK_MODE" in
  file|file_d|dir|dir_d) ;;
  *) echo "invalid_check_mode" >&2; exit 2 ;;
esac
case "$EXPECTED_DIGEST" in
  ""|*[!a-f0-9]*) echo "invalid_digest" >&2; exit 2 ;;
esac
[ "${{#EXPECTED_DIGEST}}" -eq 64 ] || {{ echo "invalid_digest_len" >&2; exit 2; }}

LOCK_FILE="/run/nodalroute-sing-box.lock"
exec 9>"$LOCK_FILE" || {{ echo "lock_open_failed" >&2; exit 4; }}
flock -n 9 || {{ printf '{{"ok":false,"rolled_back":false,"error":"operation_in_progress"}}\n'; exit 0; }}

CFG_DIR="/etc/sing-box"
CFG_PATH="/etc/sing-box/config.json"
STATE_DIR="/var/lib/sing-box"
DROPIN_DIR="/etc/systemd/system/sing-box.service.d"
DROPIN_PATH="$DROPIN_DIR/90-nodalroute-hardening.conf"
BACKUP_ROOT="/var/backups/nodalroute-sing-box"
BACKUP_DIR="$BACKUP_ROOT/$BACKUP_ID"
ROLLBACK_UNIT="nodalroute-rollback-$BACKUP_ID"

PENDING_RB="$(systemctl list-units --all --no-legend --no-pager 'nodalroute-rollback-*' 2>/dev/null | sed 's/^[[:space:]]*[●*][[:space:]]*//' | awk '$3=="active"||$3=="activating"{{print $1}}' || true)"
if [ -n "$PENDING_RB" ]; then
  printf '{{"ok":false,"rolled_back":false,"error":"rollback_already_pending"}}\n'
  exit 0
fi

if [ -e "$BACKUP_DIR" ]; then
  printf '{{"ok":false,"rolled_back":false,"error":"duplicate_backup_id"}}\n'
  exit 0
fi

if [ ! -f "$CFG_PATH" ]; then
  printf '{{"ok":false,"rolled_back":false,"error":"config_missing"}}\n'
  exit 0
fi
if ! systemctl is-active --quiet sing-box.service; then
  printf '{{"ok":false,"rolled_back":false,"error":"service_not_active"}}\n'
  exit 0
fi
OTHER_UNITS="$(systemctl list-units --type=service --all --no-legend --no-pager 'sing-box*' 2>/dev/null | sed 's/^[[:space:]]*[●*][[:space:]]*//' | awk '{{print $1}}' | grep -v '^sing-box\.service$' || true)"
if [ -n "$OTHER_UNITS" ]; then
  printf '{{"ok":false,"rolled_back":false,"error":"multiple_singbox_units"}}\n'
  exit 0
fi

if [ "$CHECK_MODE" = "dir" ] || [ "$CHECK_MODE" = "dir_d" ]; then
  EXTRA_JSON="$(find "$CFG_DIR" -type f -iname '*.json' ! -path "$CFG_PATH" 2>/dev/null || true)"
  if [ -n "$EXTRA_JSON" ]; then
    printf '{{"ok":false,"rolled_back":false,"error":"extra_json_in_config_dir"}}\n'
    exit 0
  fi
fi

# Re-verify canonical state_digest under exclusive lock before any mutation
ACTUAL_DIGEST="$(python3 - <<'DIGESTPY'
import hashlib, os, subprocess
CFG_DIR = "/etc/sing-box"
CFG_PATH = "/etc/sing-box/config.json"
def rd(p, n=2*1024*1024):
    try:
        with open(p, "rb") as f:
            return f.read(n)
    except Exception:
        return b""
p = subprocess.run(["systemctl", "show", "sing-box.service", "--no-pager", "-pExecStart", "-pFragmentPath", "-pDropInPaths"], capture_output=True, text=True, timeout=6)
props = {{}}
for line in p.stdout.splitlines():
    if "=" in line:
        k, v = line.split("=", 1)
        props[k] = v.strip()
jsons = []
for root, _, files in os.walk(CFG_DIR, followlinks=False):
    for name in files:
        if name.lower().endswith(".json"):
            jsons.append(os.path.join(root, name))
jsons = sorted(set(jsons))
dropins = sorted([x for x in props.get("DropInPaths", "").split() if x])
h = hashlib.sha256()
h.update(b"exec:")
h.update(props.get("ExecStart", "").encode("utf-8", errors="replace"))
h.update(b"\0cfg:")
h.update(rd(CFG_PATH))
h.update(b"\0jsons:")
h.update("\n".join(jsons).encode("utf-8", errors="replace"))
frag = props.get("FragmentPath", "")
if frag:
    h.update(b"\0frag:")
    h.update(frag.encode("utf-8", errors="replace"))
    h.update(b"\0")
    h.update(rd(frag, 65536))
for dp in dropins:
    h.update(b"\0dropin:")
    h.update(dp.encode("utf-8", errors="replace"))
    h.update(b"\0")
    h.update(rd(dp, 65536))
print(h.hexdigest())
DIGESTPY
)"
if [ "$ACTUAL_DIGEST" != "$EXPECTED_DIGEST" ]; then
  printf '{{"ok":false,"rolled_back":false,"error":"remote_state_changed"}}\n'
  exit 0
fi

# Fixed trusted binary paths only
if [ -x /usr/bin/sing-box ]; then
  SB_BIN="/usr/bin/sing-box"
elif [ -x /usr/local/bin/sing-box ]; then
  SB_BIN="/usr/local/bin/sing-box"
else
  printf '{{"ok":false,"rolled_back":false,"error":"singbox_bin_missing"}}\n'
  exit 0
fi

run_sb_check() {{
  case "$CHECK_MODE" in
    file)   "$SB_BIN" -c "$CFG_PATH" check >/dev/null 2>&1 ;;
    file_d) "$SB_BIN" -D "$STATE_DIR" -c "$CFG_PATH" check >/dev/null 2>&1 ;;
    dir)    "$SB_BIN" -C "$CFG_DIR" check >/dev/null 2>&1 ;;
    dir_d)  "$SB_BIN" -D "$STATE_DIR" -C "$CFG_DIR" check >/dev/null 2>&1 ;;
    *)      return 1 ;;
  esac
}}

if ! run_sb_check; then
  printf '{{"ok":false,"rolled_back":false,"error":"precheck_failed"}}\n'
  exit 0
fi

# Backup ONLY 90-nodalroute-hardening.conf state (never touch config.json or other drop-ins)
mkdir -p -m 0700 "$BACKUP_ROOT" "$BACKUP_DIR" || {{ printf '{{"ok":false,"rolled_back":false,"error":"backup_dir_failed"}}\n'; exit 0; }}
HAD_DROPIN=0
if [ -f "$DROPIN_PATH" ]; then
  HAD_DROPIN=1
  cp -p "$DROPIN_PATH" "$BACKUP_DIR/prev-dropin.conf" || {{ rm -rf "$BACKUP_DIR"; printf '{{"ok":false,"rolled_back":false,"error":"backup_copy_failed"}}\n'; exit 0; }}
fi
NOW_EPOCH="$(date +%s)"
DEADLINE_EPOCH="$((NOW_EPOCH + ROLLBACK_SECS))"

if ! cat > "$BACKUP_DIR/manifest.env" <<EOF
BACKUP_ID=$BACKUP_ID
HAD_DROPIN=$HAD_DROPIN
DEADLINE_EPOCH=$DEADLINE_EPOCH
ROLLBACK_UNIT=$ROLLBACK_UNIT
EOF
then
  rm -rf "$BACKUP_DIR"
  printf '{{"ok":false,"rolled_back":false,"error":"manifest_write_failed"}}\n'
  exit 0
fi
chmod 0600 "$BACKUP_DIR/manifest.env" || {{ rm -rf "$BACKUP_DIR"; printf '{{"ok":false,"rolled_back":false,"error":"manifest_failed"}}\n'; exit 0; }}

if ! cat > "$BACKUP_DIR/rollback.sh" <<'RBEOF'
#!/bin/sh
set -u
export LC_ALL=C
FORCE=0
if [ "${{1:-}}" = "--force" ]; then
  FORCE=1
fi
BACKUP_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
if [ "${{NR_LOCK_HELD:-0}}" != "1" ]; then
  exec 9>"/run/nodalroute-sing-box.lock" || exit 1
  flock -w 30 9 || exit 1
fi
if [ "$FORCE" -eq 0 ] && [ -f "$BACKUP_DIR/committed" ]; then
  exit 0
fi
if [ "$FORCE" -eq 0 ] && [ -f "$BACKUP_DIR/rolled_back" ]; then
  exit 0
fi
. "$BACKUP_DIR/manifest.env" || exit 1
DROPIN_PATH="/etc/systemd/system/sing-box.service.d/90-nodalroute-hardening.conf"
if [ "$HAD_DROPIN" = "1" ] && [ -f "$BACKUP_DIR/prev-dropin.conf" ]; then
  cp -p "$BACKUP_DIR/prev-dropin.conf" "$DROPIN_PATH" || exit 1
else
  rm -f "$DROPIN_PATH" || exit 1
fi
systemctl daemon-reload || exit 1
systemctl restart sing-box.service || exit 1
sleep 1
systemctl is-active --quiet sing-box.service || exit 1
date -u +"%Y-%m-%dT%H:%M:%SZ" > "$BACKUP_DIR/rolled_back" || exit 1
RBEOF
then
  rm -rf "$BACKUP_DIR"
  printf '{{"ok":false,"rolled_back":false,"error":"rollback_script_write_failed"}}\n'
  exit 0
fi
chmod 0700 "$BACKUP_DIR/rollback.sh" || {{ rm -rf "$BACKUP_DIR"; printf '{{"ok":false,"rolled_back":false,"error":"rollback_script_failed"}}\n'; exit 0; }}

# Arm independent transient systemd timer and CONFIRM active BEFORE writing drop-in
if ! systemd-run --unit="$ROLLBACK_UNIT" --on-active="${{ROLLBACK_SECS}}s" --collect --description="NodalRoute auto-rollback guard ($BACKUP_ID)" /bin/sh "$BACKUP_DIR/rollback.sh" >/dev/null 2>&1; then
  rm -rf "$BACKUP_DIR"
  printf '{{"ok":false,"rolled_back":false,"error":"rollback_timer_arm_failed"}}\n'
  exit 0
fi
if ! systemctl is-active --quiet "${{ROLLBACK_UNIT}}.timer"; then
  systemctl stop "${{ROLLBACK_UNIT}}.timer" >/dev/null 2>&1 || true
  rm -rf "$BACKUP_DIR"
  printf '{{"ok":false,"rolled_back":false,"error":"rollback_timer_not_ready"}}\n'
  exit 0
fi

fail_and_recover() {{
  REASON="$1"
  systemctl stop "${{ROLLBACK_UNIT}}.timer" >/dev/null 2>&1 || true
  if NR_LOCK_HELD=1 /bin/sh "$BACKUP_DIR/rollback.sh" --force >/dev/null 2>&1; then
    printf '{{"ok":false,"rolled_back":true,"backup_id":"%s","error":"%s"}}\n' "$BACKUP_ID" "$REASON"
  else
    printf '{{"ok":false,"rolled_back":false,"backup_id":"%s","error":"%s_and_rollback_failed"}}\n' "$BACKUP_ID" "$REASON"
  fi
  exit 0
}}

# Explicit step-by-step apply (NEVER inside `if ! func`)
mkdir -p -m 0755 "$DROPIN_DIR" || fail_and_recover "dropin_dir_failed"
TMP_DROPIN="$DROPIN_DIR/.90-nodalroute-hardening.tmp.$$"
if ! cat > "$TMP_DROPIN" <<'DROPINEOF'
{dropin_content}DROPINEOF
then
  rm -f "$TMP_DROPIN"
  fail_and_recover "dropin_write_failed"
fi
chmod 0644 "$TMP_DROPIN" || {{ rm -f "$TMP_DROPIN"; fail_and_recover "dropin_chmod_failed"; }}
mv -f "$TMP_DROPIN" "$DROPIN_PATH" || {{ rm -f "$TMP_DROPIN"; fail_and_recover "dropin_install_failed"; }}
systemctl daemon-reload || fail_and_recover "daemon_reload_failed"
run_sb_check || fail_and_recover "post_check_failed"
systemctl restart sing-box.service || fail_and_recover "service_restart_failed"
sleep 1
systemctl is-active --quiet sing-box.service || fail_and_recover "service_not_active_after_restart"

printf '{{"ok":true,"rolled_back":false,"backup_id":"%s","timer_unit":"%s.timer"}}\n' "$BACKUP_ID" "$ROLLBACK_UNIT"
NRSUDOEOF
  else
    echo "privilege_required" >&2
    exit 4
  fi
fi

# Direct root execution path (identical locked step-checked logic)
MODE="${{1:-}}"
BACKUP_ID="${{2:-}}"
ROLLBACK_SECS="${{3:-90}}"
CHECK_MODE="${{4:-}}"
EXPECTED_DIGEST="${{5:-}}"

[ "$MODE" = "apply" ] || {{ echo "invalid_mode" >&2; exit 2; }}
case "$BACKUP_ID" in
  ""|*[!A-Za-z0-9_-]*) echo "invalid_backup_id" >&2; exit 2 ;;
esac
case "$ROLLBACK_SECS" in
  ""|*[!0-9]*) echo "invalid_rollback_secs" >&2; exit 2 ;;
esac
case "$CHECK_MODE" in
  file|file_d|dir|dir_d) ;;
  *) echo "invalid_check_mode" >&2; exit 2 ;;
esac
case "$EXPECTED_DIGEST" in
  ""|*[!a-f0-9]*) echo "invalid_digest" >&2; exit 2 ;;
esac
[ "${{#EXPECTED_DIGEST}}" -eq 64 ] || {{ echo "invalid_digest_len" >&2; exit 2; }}

LOCK_FILE="/run/nodalroute-sing-box.lock"
exec 9>"$LOCK_FILE" || {{ echo "lock_open_failed" >&2; exit 4; }}
flock -n 9 || {{ printf '{{"ok":false,"rolled_back":false,"error":"operation_in_progress"}}\n'; exit 0; }}

CFG_DIR="/etc/sing-box"
CFG_PATH="/etc/sing-box/config.json"
STATE_DIR="/var/lib/sing-box"
DROPIN_DIR="/etc/systemd/system/sing-box.service.d"
DROPIN_PATH="$DROPIN_DIR/90-nodalroute-hardening.conf"
BACKUP_ROOT="/var/backups/nodalroute-sing-box"
BACKUP_DIR="$BACKUP_ROOT/$BACKUP_ID"
ROLLBACK_UNIT="nodalroute-rollback-$BACKUP_ID"

PENDING_RB="$(systemctl list-units --all --no-legend --no-pager 'nodalroute-rollback-*' 2>/dev/null | sed 's/^[[:space:]]*[●*][[:space:]]*//' | awk '$3=="active"||$3=="activating"{{print $1}}' || true)"
if [ -n "$PENDING_RB" ]; then
  printf '{{"ok":false,"rolled_back":false,"error":"rollback_already_pending"}}\n'
  exit 0
fi
if [ -e "$BACKUP_DIR" ]; then
  printf '{{"ok":false,"rolled_back":false,"error":"duplicate_backup_id"}}\n'
  exit 0
fi
if [ ! -f "$CFG_PATH" ]; then
  printf '{{"ok":false,"rolled_back":false,"error":"config_missing"}}\n'
  exit 0
fi
if ! systemctl is-active --quiet sing-box.service; then
  printf '{{"ok":false,"rolled_back":false,"error":"service_not_active"}}\n'
  exit 0
fi
OTHER_UNITS="$(systemctl list-units --type=service --all --no-legend --no-pager 'sing-box*' 2>/dev/null | sed 's/^[[:space:]]*[●*][[:space:]]*//' | awk '{{print $1}}' | grep -v '^sing-box\.service$' || true)"
if [ -n "$OTHER_UNITS" ]; then
  printf '{{"ok":false,"rolled_back":false,"error":"multiple_singbox_units"}}\n'
  exit 0
fi
if [ "$CHECK_MODE" = "dir" ] || [ "$CHECK_MODE" = "dir_d" ]; then
  EXTRA_JSON="$(find "$CFG_DIR" -type f -iname '*.json' ! -path "$CFG_PATH" 2>/dev/null || true)"
  if [ -n "$EXTRA_JSON" ]; then
    printf '{{"ok":false,"rolled_back":false,"error":"extra_json_in_config_dir"}}\n'
    exit 0
  fi
fi

ACTUAL_DIGEST="$(python3 - <<'DIGESTPY'
import hashlib, os, subprocess
CFG_DIR = "/etc/sing-box"
CFG_PATH = "/etc/sing-box/config.json"
def rd(p, n=2*1024*1024):
    try:
        with open(p, "rb") as f:
            return f.read(n)
    except Exception:
        return b""
p = subprocess.run(["systemctl", "show", "sing-box.service", "--no-pager", "-pExecStart", "-pFragmentPath", "-pDropInPaths"], capture_output=True, text=True, timeout=6)
props = {{}}
for line in p.stdout.splitlines():
    if "=" in line:
        k, v = line.split("=", 1)
        props[k] = v.strip()
jsons = []
for root, _, files in os.walk(CFG_DIR, followlinks=False):
    for name in files:
        if name.lower().endswith(".json"):
            jsons.append(os.path.join(root, name))
jsons = sorted(set(jsons))
dropins = sorted([x for x in props.get("DropInPaths", "").split() if x])
h = hashlib.sha256()
h.update(b"exec:")
h.update(props.get("ExecStart", "").encode("utf-8", errors="replace"))
h.update(b"\0cfg:")
h.update(rd(CFG_PATH))
h.update(b"\0jsons:")
h.update("\n".join(jsons).encode("utf-8", errors="replace"))
frag = props.get("FragmentPath", "")
if frag:
    h.update(b"\0frag:")
    h.update(frag.encode("utf-8", errors="replace"))
    h.update(b"\0")
    h.update(rd(frag, 65536))
for dp in dropins:
    h.update(b"\0dropin:")
    h.update(dp.encode("utf-8", errors="replace"))
    h.update(b"\0")
    h.update(rd(dp, 65536))
print(h.hexdigest())
DIGESTPY
)"
if [ "$ACTUAL_DIGEST" != "$EXPECTED_DIGEST" ]; then
  printf '{{"ok":false,"rolled_back":false,"error":"remote_state_changed"}}\n'
  exit 0
fi

if [ -x /usr/bin/sing-box ]; then
  SB_BIN="/usr/bin/sing-box"
elif [ -x /usr/local/bin/sing-box ]; then
  SB_BIN="/usr/local/bin/sing-box"
else
  printf '{{"ok":false,"rolled_back":false,"error":"singbox_bin_missing"}}\n'
  exit 0
fi

run_sb_check() {{
  case "$CHECK_MODE" in
    file)   "$SB_BIN" -c "$CFG_PATH" check >/dev/null 2>&1 ;;
    file_d) "$SB_BIN" -D "$STATE_DIR" -c "$CFG_PATH" check >/dev/null 2>&1 ;;
    dir)    "$SB_BIN" -C "$CFG_DIR" check >/dev/null 2>&1 ;;
    dir_d)  "$SB_BIN" -D "$STATE_DIR" -C "$CFG_DIR" check >/dev/null 2>&1 ;;
    *)      return 1 ;;
  esac
}}

if ! run_sb_check; then
  printf '{{"ok":false,"rolled_back":false,"error":"precheck_failed"}}\n'
  exit 0
fi

mkdir -p -m 0700 "$BACKUP_ROOT" "$BACKUP_DIR" || {{ printf '{{"ok":false,"rolled_back":false,"error":"backup_dir_failed"}}\n'; exit 0; }}
HAD_DROPIN=0
if [ -f "$DROPIN_PATH" ]; then
  HAD_DROPIN=1
  cp -p "$DROPIN_PATH" "$BACKUP_DIR/prev-dropin.conf" || {{ rm -rf "$BACKUP_DIR"; printf '{{"ok":false,"rolled_back":false,"error":"backup_copy_failed"}}\n'; exit 0; }}
fi
NOW_EPOCH="$(date +%s)"
DEADLINE_EPOCH="$((NOW_EPOCH + ROLLBACK_SECS))"

if ! cat > "$BACKUP_DIR/manifest.env" <<EOF
BACKUP_ID=$BACKUP_ID
HAD_DROPIN=$HAD_DROPIN
DEADLINE_EPOCH=$DEADLINE_EPOCH
ROLLBACK_UNIT=$ROLLBACK_UNIT
EOF
then
  rm -rf "$BACKUP_DIR"
  printf '{{"ok":false,"rolled_back":false,"error":"manifest_write_failed"}}\n'
  exit 0
fi
chmod 0600 "$BACKUP_DIR/manifest.env" || {{ rm -rf "$BACKUP_DIR"; printf '{{"ok":false,"rolled_back":false,"error":"manifest_failed"}}\n'; exit 0; }}

if ! cat > "$BACKUP_DIR/rollback.sh" <<'RBEOF'
#!/bin/sh
set -u
export LC_ALL=C
FORCE=0
if [ "${{1:-}}" = "--force" ]; then
  FORCE=1
fi
BACKUP_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
if [ "${{NR_LOCK_HELD:-0}}" != "1" ]; then
  exec 9>"/run/nodalroute-sing-box.lock" || exit 1
  flock -w 30 9 || exit 1
fi
if [ "$FORCE" -eq 0 ] && [ -f "$BACKUP_DIR/committed" ]; then
  exit 0
fi
if [ "$FORCE" -eq 0 ] && [ -f "$BACKUP_DIR/rolled_back" ]; then
  exit 0
fi
. "$BACKUP_DIR/manifest.env" || exit 1
DROPIN_PATH="/etc/systemd/system/sing-box.service.d/90-nodalroute-hardening.conf"
if [ "$HAD_DROPIN" = "1" ] && [ -f "$BACKUP_DIR/prev-dropin.conf" ]; then
  cp -p "$BACKUP_DIR/prev-dropin.conf" "$DROPIN_PATH" || exit 1
else
  rm -f "$DROPIN_PATH" || exit 1
fi
systemctl daemon-reload || exit 1
systemctl restart sing-box.service || exit 1
sleep 1
systemctl is-active --quiet sing-box.service || exit 1
date -u +"%Y-%m-%dT%H:%M:%SZ" > "$BACKUP_DIR/rolled_back" || exit 1
RBEOF
then
  rm -rf "$BACKUP_DIR"
  printf '{{"ok":false,"rolled_back":false,"error":"rollback_script_write_failed"}}\n'
  exit 0
fi
chmod 0700 "$BACKUP_DIR/rollback.sh" || {{ rm -rf "$BACKUP_DIR"; printf '{{"ok":false,"rolled_back":false,"error":"rollback_script_failed"}}\n'; exit 0; }}

if ! systemd-run --unit="$ROLLBACK_UNIT" --on-active="${{ROLLBACK_SECS}}s" --collect --description="NodalRoute auto-rollback guard ($BACKUP_ID)" /bin/sh "$BACKUP_DIR/rollback.sh" >/dev/null 2>&1; then
  rm -rf "$BACKUP_DIR"
  printf '{{"ok":false,"rolled_back":false,"error":"rollback_timer_arm_failed"}}\n'
  exit 0
fi
if ! systemctl is-active --quiet "${{ROLLBACK_UNIT}}.timer"; then
  systemctl stop "${{ROLLBACK_UNIT}}.timer" >/dev/null 2>&1 || true
  rm -rf "$BACKUP_DIR"
  printf '{{"ok":false,"rolled_back":false,"error":"rollback_timer_not_ready"}}\n'
  exit 0
fi

fail_and_recover() {{
  REASON="$1"
  systemctl stop "${{ROLLBACK_UNIT}}.timer" >/dev/null 2>&1 || true
  if NR_LOCK_HELD=1 /bin/sh "$BACKUP_DIR/rollback.sh" --force >/dev/null 2>&1; then
    printf '{{"ok":false,"rolled_back":true,"backup_id":"%s","error":"%s"}}\n' "$BACKUP_ID" "$REASON"
  else
    printf '{{"ok":false,"rolled_back":false,"backup_id":"%s","error":"%s_and_rollback_failed"}}\n' "$BACKUP_ID" "$REASON"
  fi
  exit 0
}}

mkdir -p -m 0755 "$DROPIN_DIR" || fail_and_recover "dropin_dir_failed"
TMP_DROPIN="$DROPIN_DIR/.90-nodalroute-hardening.tmp.$$"
if ! cat > "$TMP_DROPIN" <<'DROPINEOF'
{dropin_content}DROPINEOF
then
  rm -f "$TMP_DROPIN"
  fail_and_recover "dropin_write_failed"
fi
chmod 0644 "$TMP_DROPIN" || {{ rm -f "$TMP_DROPIN"; fail_and_recover "dropin_chmod_failed"; }}
mv -f "$TMP_DROPIN" "$DROPIN_PATH" || {{ rm -f "$TMP_DROPIN"; fail_and_recover "dropin_install_failed"; }}
systemctl daemon-reload || fail_and_recover "daemon_reload_failed"
run_sb_check || fail_and_recover "post_check_failed"
systemctl restart sing-box.service || fail_and_recover "service_restart_failed"
sleep 1
systemctl is-active --quiet sing-box.service || fail_and_recover "service_not_active_after_restart"

printf '{{"ok":true,"rolled_back":false,"backup_id":"%s","timer_unit":"%s.timer"}}\n' "$BACKUP_ID" "$ROLLBACK_UNIT"
"#
    )
}

/// Disarms the server-side independent rollback timer ONLY when locked, before deadline,
/// timer is still waiting, and rollback has not started or completed.
/// Invocation: `sh -s -- disarm <backup_id>`
pub const HARDENING_DISARM_SCRIPT: &str = r#"set -u
export LC_ALL=C

run_disarm() {
  MODE="${1:-}"
  BACKUP_ID="${2:-}"
  [ "$MODE" = "disarm" ] || { echo "invalid_mode" >&2; exit 2; }
  case "$BACKUP_ID" in
    ""|*[!A-Za-z0-9_-]*) echo "invalid_backup_id" >&2; exit 2 ;;
  esac

  exec 9>"/run/nodalroute-sing-box.lock" || { echo "lock_open_failed" >&2; exit 4; }
  flock -w 15 9 || { printf '{"ok":false,"disarmed":false,"error":"lock_timeout"}\n'; exit 0; }

  BACKUP_DIR="/var/backups/nodalroute-sing-box/$BACKUP_ID"
  ROLLBACK_UNIT="nodalroute-rollback-$BACKUP_ID"
  [ -f "$BACKUP_DIR/manifest.env" ] || { printf '{"ok":false,"disarmed":false,"error":"backup_missing"}\n'; exit 0; }
  . "$BACKUP_DIR/manifest.env" || { printf '{"ok":false,"disarmed":false,"error":"manifest_unreadable"}\n'; exit 0; }

  if [ -f "$BACKUP_DIR/rolled_back" ]; then
    printf '{"ok":false,"disarmed":false,"error":"already_rolled_back"}\n'
    exit 0
  fi
  if [ -f "$BACKUP_DIR/committed" ]; then
    printf '{"ok":false,"disarmed":false,"error":"already_committed"}\n'
    exit 0
  fi
  NOW_EPOCH="$(date +%s)"
  if [ "$NOW_EPOCH" -ge "${DEADLINE_EPOCH:-0}" ]; then
    printf '{"ok":false,"disarmed":false,"error":"commit_deadline_expired"}\n'
    exit 0
  fi
  SVC_STATE="$(systemctl is-active "${ROLLBACK_UNIT}.service" 2>/dev/null || true)"
  if [ "$SVC_STATE" = "active" ] || [ "$SVC_STATE" = "activating" ]; then
    printf '{"ok":false,"disarmed":false,"error":"rollback_in_progress"}\n'
    exit 0
  fi
  if ! systemctl is-active --quiet "${ROLLBACK_UNIT}.timer"; then
    printf '{"ok":false,"disarmed":false,"error":"rollback_timer_inactive"}\n'
    exit 0
  fi

  date -u +"%Y-%m-%dT%H:%M:%SZ" > "$BACKUP_DIR/committed" || { printf '{"ok":false,"disarmed":false,"error":"commit_write_failed"}\n'; exit 0; }
  systemctl stop "${ROLLBACK_UNIT}.timer" >/dev/null 2>&1 || true
  printf '{"ok":true,"disarmed":true,"backup_id":"%s"}\n' "$BACKUP_ID"
}

if [ "$(id -u)" -ne 0 ]; then
  if command -v sudo >/dev/null 2>&1 && sudo -n true >/dev/null 2>&1; then
    exec sudo -n /bin/sh -s -- "$@" <<'NRSUDOEOF'
set -u
export LC_ALL=C
MODE="${1:-}"
BACKUP_ID="${2:-}"
[ "$MODE" = "disarm" ] || { echo "invalid_mode" >&2; exit 2; }
case "$BACKUP_ID" in
  ""|*[!A-Za-z0-9_-]*) echo "invalid_backup_id" >&2; exit 2 ;;
esac
exec 9>"/run/nodalroute-sing-box.lock" || { echo "lock_open_failed" >&2; exit 4; }
flock -w 15 9 || { printf '{"ok":false,"disarmed":false,"error":"lock_timeout"}\n'; exit 0; }
BACKUP_DIR="/var/backups/nodalroute-sing-box/$BACKUP_ID"
ROLLBACK_UNIT="nodalroute-rollback-$BACKUP_ID"
[ -f "$BACKUP_DIR/manifest.env" ] || { printf '{"ok":false,"disarmed":false,"error":"backup_missing"}\n'; exit 0; }
. "$BACKUP_DIR/manifest.env" || { printf '{"ok":false,"disarmed":false,"error":"manifest_unreadable"}\n'; exit 0; }
if [ -f "$BACKUP_DIR/rolled_back" ]; then
  printf '{"ok":false,"disarmed":false,"error":"already_rolled_back"}\n'
  exit 0
fi
if [ -f "$BACKUP_DIR/committed" ]; then
  printf '{"ok":false,"disarmed":false,"error":"already_committed"}\n'
  exit 0
fi
NOW_EPOCH="$(date +%s)"
if [ "$NOW_EPOCH" -ge "${DEADLINE_EPOCH:-0}" ]; then
  printf '{"ok":false,"disarmed":false,"error":"commit_deadline_expired"}\n'
  exit 0
fi
SVC_STATE="$(systemctl is-active "${ROLLBACK_UNIT}.service" 2>/dev/null || true)"
if [ "$SVC_STATE" = "active" ] || [ "$SVC_STATE" = "activating" ]; then
  printf '{"ok":false,"disarmed":false,"error":"rollback_in_progress"}\n'
  exit 0
fi
if ! systemctl is-active --quiet "${ROLLBACK_UNIT}.timer"; then
  printf '{"ok":false,"disarmed":false,"error":"rollback_timer_inactive"}\n'
  exit 0
fi
date -u +"%Y-%m-%dT%H:%M:%SZ" > "$BACKUP_DIR/committed" || { printf '{"ok":false,"disarmed":false,"error":"commit_write_failed"}\n'; exit 0; }
systemctl stop "${ROLLBACK_UNIT}.timer" >/dev/null 2>&1 || true
printf '{"ok":true,"disarmed":true,"backup_id":"%s"}\n' "$BACKUP_ID"
NRSUDOEOF
  else
    echo "privilege_required" >&2
    exit 4
  fi
fi

run_disarm "$@"
"#;

/// Manual or post-failure rollback script.
/// Never interrupts an already-running rollback service (stops ONLY the pending `.timer`
/// and serializes via `flock`), rejects stale backups on manual restore, and checks all exit codes.
/// Invocation: `sh -s -- rollback <backup_id> <post_fail|manual>`
pub const HARDENING_ROLLBACK_SCRIPT: &str = r#"set -u
export LC_ALL=C

run_rollback() {
  MODE="${1:-}"
  BACKUP_ID="${2:-}"
  REASON_MODE="${3:-manual}"
  [ "$MODE" = "rollback" ] || { echo "invalid_mode" >&2; exit 2; }
  case "$BACKUP_ID" in
    ""|*[!A-Za-z0-9_-]*) echo "invalid_backup_id" >&2; exit 2 ;;
  esac
  case "$REASON_MODE" in
    manual|post_fail) ;;
    *) echo "invalid_reason_mode" >&2; exit 2 ;;
  esac

  exec 9>"/run/nodalroute-sing-box.lock" || { echo "lock_open_failed" >&2; exit 4; }
  flock -w 20 9 || { printf '{"ok":false,"restored":false,"error":"lock_timeout"}\n'; exit 0; }

  BACKUP_ROOT="/var/backups/nodalroute-sing-box"
  BACKUP_DIR="$BACKUP_ROOT/$BACKUP_ID"
  ROLLBACK_UNIT="nodalroute-rollback-$BACKUP_ID"
  [ -x "$BACKUP_DIR/rollback.sh" ] || { printf '{"ok":false,"restored":false,"error":"rollback_script_missing"}\n'; exit 0; }

  if [ "$REASON_MODE" = "manual" ]; then
    LATEST="$(ls -1 "$BACKUP_ROOT" 2>/dev/null | grep -E '^[A-Za-z0-9_-]{8,64}$' | sort | tail -n 1 || true)"
    if [ "$LATEST" != "$BACKUP_ID" ]; then
      printf '{"ok":false,"restored":false,"error":"stale_backup_rejected"}\n'
      exit 0
    fi
    if [ -f "$BACKUP_DIR/rolled_back" ]; then
      printf '{"ok":false,"restored":false,"error":"backup_already_restored"}\n'
      exit 0
    fi
  fi

  # Stop ONLY the timer; NEVER stop an already-running rollback service.
  systemctl stop "${ROLLBACK_UNIT}.timer" >/dev/null 2>&1 || true

  if [ -f "$BACKUP_DIR/rolled_back" ]; then
    if systemctl is-active --quiet sing-box.service; then
      printf '{"ok":true,"restored":true,"backup_id":"%s"}\n' "$BACKUP_ID"
    else
      printf '{"ok":false,"restored":false,"error":"service_inactive_after_prior_rollback"}\n'
    fi
    exit 0
  fi

  if ! NR_LOCK_HELD=1 /bin/sh "$BACKUP_DIR/rollback.sh" --force >/dev/null 2>&1; then
    printf '{"ok":false,"restored":false,"error":"rollback_script_failed"}\n'
    exit 0
  fi
  if ! systemctl is-active --quiet sing-box.service; then
    printf '{"ok":false,"restored":false,"error":"service_inactive_after_rollback"}\n'
    exit 0
  fi
  printf '{"ok":true,"restored":true,"backup_id":"%s"}\n' "$BACKUP_ID"
}

if [ "$(id -u)" -ne 0 ]; then
  if command -v sudo >/dev/null 2>&1 && sudo -n true >/dev/null 2>&1; then
    exec sudo -n /bin/sh -s -- "$@" <<'NRSUDOEOF'
set -u
export LC_ALL=C
MODE="${1:-}"
BACKUP_ID="${2:-}"
REASON_MODE="${3:-manual}"
[ "$MODE" = "rollback" ] || { echo "invalid_mode" >&2; exit 2; }
case "$BACKUP_ID" in
  ""|*[!A-Za-z0-9_-]*) echo "invalid_backup_id" >&2; exit 2 ;;
esac
case "$REASON_MODE" in
  manual|post_fail) ;;
  *) echo "invalid_reason_mode" >&2; exit 2 ;;
esac
exec 9>"/run/nodalroute-sing-box.lock" || { echo "lock_open_failed" >&2; exit 4; }
flock -w 20 9 || { printf '{"ok":false,"restored":false,"error":"lock_timeout"}\n'; exit 0; }
BACKUP_ROOT="/var/backups/nodalroute-sing-box"
BACKUP_DIR="$BACKUP_ROOT/$BACKUP_ID"
ROLLBACK_UNIT="nodalroute-rollback-$BACKUP_ID"
[ -x "$BACKUP_DIR/rollback.sh" ] || { printf '{"ok":false,"restored":false,"error":"rollback_script_missing"}\n'; exit 0; }
if [ "$REASON_MODE" = "manual" ]; then
  LATEST="$(ls -1 "$BACKUP_ROOT" 2>/dev/null | grep -E '^[A-Za-z0-9_-]{8,64}$' | sort | tail -n 1 || true)"
  if [ "$LATEST" != "$BACKUP_ID" ]; then
    printf '{"ok":false,"restored":false,"error":"stale_backup_rejected"}\n'
    exit 0
  fi
  if [ -f "$BACKUP_DIR/rolled_back" ]; then
    printf '{"ok":false,"restored":false,"error":"backup_already_restored"}\n'
    exit 0
  fi
fi
systemctl stop "${ROLLBACK_UNIT}.timer" >/dev/null 2>&1 || true
if [ -f "$BACKUP_DIR/rolled_back" ]; then
  if systemctl is-active --quiet sing-box.service; then
    printf '{"ok":true,"restored":true,"backup_id":"%s"}\n' "$BACKUP_ID"
  else
    printf '{"ok":false,"restored":false,"error":"service_inactive_after_prior_rollback"}\n'
  fi
  exit 0
fi
if ! NR_LOCK_HELD=1 /bin/sh "$BACKUP_DIR/rollback.sh" --force >/dev/null 2>&1; then
  printf '{"ok":false,"restored":false,"error":"rollback_script_failed"}\n'
  exit 0
fi
if ! systemctl is-active --quiet sing-box.service; then
  printf '{"ok":false,"restored":false,"error":"service_inactive_after_rollback"}\n'
  exit 0
fi
printf '{"ok":true,"restored":true,"backup_id":"%s"}\n' "$BACKUP_ID"
NRSUDOEOF
  else
    echo "privilege_required" >&2
    exit 4
  fi
fi

run_rollback "$@"
"#;

/// Strictly read-only server telemetry snapshot script for Debian 13 systemd sing-box.
/// Invocation: `sh -s -- monitor <protocol> <port>`
/// - Never writes files, never installs agents, never reads config.json, passwords, or private keys.
/// - Emits a single bounded whitelisted JSON object with raw monotonic counters for delta calculation.
pub const MONITOR_SCRIPT: &str = r###"set -eu
export LC_ALL=C
MODE="${1:-}"
PROTO="${2:-}"
PORT="${3:-0}"
[ "$MODE" = "monitor" ] || { echo "invalid mode" >&2; exit 2; }
case "$PROTO" in
  shadowsocks|hysteria2) ;;
  *) echo "unsupported protocol" >&2; exit 2 ;;
esac
case "$PORT" in
  ""|*[!0-9]*) echo "invalid port" >&2; exit 2 ;;
esac

if ! command -v python3 >/dev/null 2>&1; then
  echo "python3_required" >&2
  exit 3
fi

SUDO_PREFIX=""
CAN_PRIV=0
if [ "$(id -u)" -eq 0 ]; then
  CAN_PRIV=1
elif command -v sudo >/dev/null 2>&1 && sudo -n true >/dev/null 2>&1; then
  SUDO_PREFIX="sudo -n"
  CAN_PRIV=1
fi

export NR_PROTO="$PROTO"
export NR_PORT="$PORT"
export NR_CAN_PRIV="$CAN_PRIV"
export NR_SUDO="$SUDO_PREFIX"

python3 - <<'PY'
import json
import os
import re
import shutil
import subprocess
import time

PROTO = os.environ.get("NR_PROTO", "")
PORT = int(os.environ.get("NR_PORT", "0") or "0")
CAN_PRIV = os.environ.get("NR_CAN_PRIV", "0") == "1"
SUDO = os.environ.get("NR_SUDO", "").split() if os.environ.get("NR_SUDO") else []

def run(cmd, timeout=4, use_sudo=False):
    full = (SUDO + cmd) if (use_sudo and SUDO) else cmd
    try:
        p = subprocess.run(full, capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout
    except Exception:
        return -1, ""

def parse_int(val):
    try:
        v = int(str(val).strip())
        if v < 0 or v >= 18446744073709551615:
            return None
        return v
    except Exception:
        return None

mono_ns = time.monotonic_ns()
host_uptime_secs = None
try:
    with open("/proc/uptime", "r", encoding="utf-8") as f:
        part = f.read().split()[0]
        host_uptime_secs = int(float(part))
except Exception:
    pass

# Host CPU raw counters from /proc/stat
host_cpu_total_jiffies = None
host_cpu_idle_jiffies = None
host_cpu_cores = os.cpu_count()
try:
    with open("/proc/stat", "r", encoding="utf-8") as f:
        first = f.readline().strip().split()
        if len(first) >= 5 and first[0] == "cpu":
            vals = [int(x) for x in first[1:11]]
            host_cpu_total_jiffies = sum(vals)
            host_cpu_idle_jiffies = vals[3] + (vals[4] if len(vals) > 4 else 0)
except Exception:
    pass

load_avg = [None, None, None]
try:
    with open("/proc/loadavg", "r", encoding="utf-8") as f:
        parts = f.read().split()
        for idx in range(3):
            if idx < len(parts):
                load_avg[idx] = round(float(parts[idx]), 2)
except Exception:
    pass

# Host memory from /proc/meminfo
host_mem_total_bytes = None
host_mem_available_bytes = None
try:
    mem_free = None
    buffers = None
    cached = None
    with open("/proc/meminfo", "r", encoding="utf-8") as f:
        for line in f:
            if line.startswith("MemTotal:"):
                host_mem_total_bytes = int(line.split()[1]) * 1024
            elif line.startswith("MemAvailable:"):
                host_mem_available_bytes = int(line.split()[1]) * 1024
            elif line.startswith("MemFree:"):
                mem_free = int(line.split()[1]) * 1024
            elif line.startswith("Buffers:"):
                buffers = int(line.split()[1]) * 1024
            elif line.startswith("Cached:"):
                cached = int(line.split()[1]) * 1024
    if host_mem_available_bytes is None and mem_free is not None:
        host_mem_available_bytes = mem_free + (buffers or 0) + (cached or 0)
except Exception:
    pass

# systemd sing-box.service status (read-only)
unit_props = {}
if shutil.which("systemctl") and os.path.isdir("/run/systemd/system"):
    props = [
        "ActiveState", "SubState", "MainPID",
        "ActiveEnterTimestampMonotonic", "NRestarts",
        "CPUUsageNSec", "MemoryCurrent",
    ]
    rc, out = run(["systemctl", "show", "sing-box.service", "--no-pager"] + [f"-p{p}" for p in props])
    if rc == 0:
        for line in out.splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                unit_props[k] = v.strip()

active_state = unit_props.get("ActiveState") or "unknown"
sub_state = unit_props.get("SubState") or "unknown"
main_pid_raw = parse_int(unit_props.get("MainPID"))
main_pid = main_pid_raw if (main_pid_raw is not None and main_pid_raw > 0) else None
restart_count = parse_int(unit_props.get("NRestarts"))
process_memory_current_bytes = parse_int(unit_props.get("MemoryCurrent"))
process_cpu_ns = parse_int(unit_props.get("CPUUsageNSec"))

process_uptime_secs = None
enter_mono_us = parse_int(unit_props.get("ActiveEnterTimestampMonotonic"))
if active_state == "active" and enter_mono_us is not None and enter_mono_us > 0:
    now_mono_us = mono_ns // 1000
    if now_mono_us >= enter_mono_us:
        process_uptime_secs = (now_mono_us - enter_mono_us) // 1_000_000

process_rss_bytes = None
if main_pid is not None:
    try:
        with open(f"/proc/{main_pid}/status", "r", encoding="utf-8") as f:
            for line in f:
                if line.startswith("VmRSS:"):
                    process_rss_bytes = int(line.split()[1]) * 1024
                    break
    except Exception:
        pass
    if process_cpu_ns is None:
        try:
            clk = os.sysconf("SC_CLK_TCK")
            with open(f"/proc/{main_pid}/stat", "r", encoding="utf-8") as f:
                raw_stat = f.read()
            rparen = raw_stat.rfind(")")
            if rparen != -1 and clk > 0:
                rest = raw_stat[rparen + 2:].split()
                if len(rest) > 12:
                    ticks = int(rest[11]) + int(rest[12])
                    process_cpu_ns = (ticks * 1_000_000_000) // clk
        except Exception:
            pass

# Host NIC RX/TX raw counters (explicit host_nic scope)
def pick_default_iface():
    try:
        with open("/proc/net/route", "r", encoding="utf-8") as f:
            next(f, None)
            for line in f:
                cols = line.split()
                if len(cols) >= 4 and cols[1] == "00000000":
                    return cols[0]
    except Exception:
        pass
    if shutil.which("ip"):
        rc, out = run(["ip", "-o", "-6", "route", "show", "default"])
        if rc == 0:
            m = re.search(r"\bdev\s+([^\s]+)", out)
            if m:
                return m.group(1)
    return None

VIRTUAL_PREFIXES = ("lo", "docker", "veth", "br-", "virbr", "tailscale", "wg", "tun", "tap")
default_iface = pick_default_iface()
net_interface = None
net_rx_bytes = None
net_tx_bytes = None
try:
    dev_map = {}
    with open("/proc/net/dev", "r", encoding="utf-8") as f:
        for line in f.readlines()[2:]:
            if ":" not in line:
                continue
            name, rest = line.split(":", 1)
            name = name.strip()
            cols = rest.split()
            if len(cols) >= 9:
                dev_map[name] = (int(cols[0]), int(cols[8]))
    if default_iface and default_iface in dev_map:
        net_interface = default_iface
        net_rx_bytes, net_tx_bytes = dev_map[default_iface]
    else:
        phys = [
            (k, v) for k, v in dev_map.items()
            if k != "lo" and not k.startswith(VIRTUAL_PREFIXES)
        ]
        if len(phys) == 1:
            net_interface = phys[0][0]
            net_rx_bytes, net_tx_bytes = phys[0][1]
        elif len(phys) > 1:
            net_interface = "non_loopback_sum"
            net_rx_bytes = sum(v[0] for _, v in phys)
            net_tx_bytes = sum(v[1] for _, v in phys)
except Exception:
    pass

# Host & inbound TCP/UDP counts from /proc/net/* (always readable, no secrets)
def scan_proc_net(paths, match_port, target_states=None):
    total = 0
    matched = 0
    readable = False
    port_hex = f"{match_port:04X}"
    for p in paths:
        try:
            with open(p, "r", encoding="utf-8") as f:
                lines = f.readlines()[1:]
                readable = True
                for line in lines:
                    cols = line.split()
                    if len(cols) < 4:
                        continue
                    local = cols[1]
                    st = cols[3].upper()
                    if target_states is not None and st not in target_states:
                        continue
                    total += 1
                    if ":" in local and local.rsplit(":", 1)[1].upper() == port_hex:
                        matched += 1
        except Exception:
            pass
    if not readable:
        return None, None
    return total, matched

host_tcp_established, inbound_tcp_est_raw = scan_proc_net(
    ["/proc/net/tcp", "/proc/net/tcp6"], PORT, {"01"}
)
_, inbound_tcp_listen_count = scan_proc_net(
    ["/proc/net/tcp", "/proc/net/tcp6"], PORT, {"0A"}
)
host_udp_sockets, inbound_udp_raw = scan_proc_net(
    ["/proc/net/udp", "/proc/net/udp6"], PORT, None
)

inbound_protocol_family = "udp" if PROTO == "hysteria2" else "tcp"
if PROTO == "hysteria2":
    inbound_port_listening = (inbound_udp_raw > 0) if inbound_udp_raw is not None else None
    inbound_tcp_established = None
    inbound_udp_sockets = inbound_udp_raw
else:
    inbound_port_listening = (inbound_tcp_listen_count > 0) if inbound_tcp_listen_count is not None else None
    inbound_tcp_established = inbound_tcp_est_raw
    inbound_udp_sockets = None

# sing-box process socket counts via ss -p (only when PID visibility is verified)
process_tcp_connections = None
process_udp_sockets = None
if main_pid is not None and shutil.which("ss"):
    pid_token_a = f"pid={main_pid},"
    pid_token_b = f"pid={main_pid})"
    same_uid = False
    try:
        same_uid = os.stat(f"/proc/{main_pid}").st_uid == os.geteuid()
    except Exception:
        same_uid = False
    use_priv = CAN_PRIV
    pid_visible = False
    if use_priv:
        rc_vis, out_vis = run(["ss", "-H", "-tulnp"], use_sudo=True)
        pid_visible = (rc_vis == 0 and "users:((" in out_vis)
    elif same_uid:
        rc_vis, out_vis = run(["ss", "-H", "-atunp"], use_sudo=False)
        pid_visible = (rc_vis == 0 and (pid_token_a in out_vis or pid_token_b in out_vis))
    if pid_visible:
        rc_t, out_t = run(["ss", "-H", "-tnp"], use_sudo=use_priv)
        if rc_t == 0:
            cnt = 0
            for line in out_t.splitlines():
                if pid_token_a in line or pid_token_b in line:
                    cnt += 1
            process_tcp_connections = cnt
        rc_u, out_u = run(["ss", "-H", "-a", "-unp"], use_sudo=use_priv)
        if rc_u == 0:
            cnt = 0
            for line in out_u.splitlines():
                if pid_token_a in line or pid_token_b in line:
                    cnt += 1
            process_udp_sockets = cnt

result = {
    "mono_ns": mono_ns,
    "host_uptime_secs": host_uptime_secs,
    "unit_name": "sing-box.service",
    "active_state": active_state[:32],
    "sub_state": sub_state[:32],
    "main_pid": main_pid,
    "process_uptime_secs": process_uptime_secs,
    "restart_count": restart_count,
    "inbound_port_listening": inbound_port_listening,
    "inbound_protocol_family": inbound_protocol_family,
    "host_cpu_total_jiffies": host_cpu_total_jiffies,
    "host_cpu_idle_jiffies": host_cpu_idle_jiffies,
    "host_cpu_cores": host_cpu_cores,
    "load_avg_1m": load_avg[0],
    "load_avg_5m": load_avg[1],
    "load_avg_15m": load_avg[2],
    "process_cpu_ns": process_cpu_ns,
    "host_mem_total_bytes": host_mem_total_bytes,
    "host_mem_available_bytes": host_mem_available_bytes,
    "process_rss_bytes": process_rss_bytes,
    "process_memory_current_bytes": process_memory_current_bytes,
    "net_interface": net_interface[:64] if isinstance(net_interface, str) else None,
    "net_rx_bytes": net_rx_bytes,
    "net_tx_bytes": net_tx_bytes,
    "inbound_tcp_established": inbound_tcp_established,
    "inbound_udp_sockets": inbound_udp_sockets,
    "process_tcp_connections": process_tcp_connections,
    "process_udp_sockets": process_udp_sockets,
    "host_tcp_established": host_tcp_established,
    "host_udp_sockets": host_udp_sockets,
}
print(json.dumps(result, ensure_ascii=False))
PY
"###;

/// Strictly read-only server availability + fixed official HTTPS LLM endpoint probe script.
/// Invocation: `sh -s -- diagnose <protocol> <port>`
/// - Never accepts arbitrary URLs; probes ONLY the 8 hardcoded official HTTPS endpoints.
/// - Never writes files, never modifies server state, never sends credentials/tokens,
///   never returns response bodies, headers, server IPs, or secrets.
pub const DIAGNOSE_SCRIPT: &str = r###"set -eu
export LC_ALL=C
MODE="${1:-}"
PROTO="${2:-}"
PORT="${3:-0}"
[ "$MODE" = "diagnose" ] || { echo "invalid mode" >&2; exit 2; }
case "$PROTO" in
  shadowsocks|hysteria2) ;;
  *) echo "unsupported protocol" >&2; exit 2 ;;
esac
case "$PORT" in
  ""|*[!0-9]*) echo "invalid port" >&2; exit 2 ;;
esac

if ! command -v python3 >/dev/null 2>&1; then
  echo "python3_required" >&2
  exit 3
fi

export NR_PROTO="$PROTO"
export NR_PORT="$PORT"

python3 - <<'PY'
import concurrent.futures
import json
import os
import shutil
import socket
import ssl
import subprocess
import time
import urllib.error
import urllib.request

PROTO = os.environ.get("NR_PROTO", "")
PORT = int(os.environ.get("NR_PORT", "0") or "0")

FIXED_ENDPOINTS = [
    ("openai_web", "https://chatgpt.com/", False),
    ("openai_api", "https://api.openai.com/v1/models", True),
    ("claude_web", "https://claude.ai/", False),
    ("claude_api", "https://api.anthropic.com/v1/messages", True),
    ("gemini_web", "https://gemini.google.com/", False),
    ("gemini_api", "https://generativelanguage.googleapis.com/v1beta/models", True),
    ("antigravity_web", "https://antigravity.google/", False),
    ("antigravity_api", "https://cloudcode-pa.googleapis.com/", True),
]

GEO_MARKERS = (
    "unsupported_country_region_territory",
    "country, region, or territory not supported",
    "not available in your country",
    "region is not supported",
    "user location is not supported",
)

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

def read_cpu_sample():
    try:
        with open("/proc/stat", "r", encoding="utf-8") as f:
            first = f.readline().strip().split()
            if len(first) >= 5 and first[0] == "cpu":
                vals = [int(x) for x in first[1:11]]
                return sum(vals), vals[3] + (vals[4] if len(vals) > 4 else 0)
    except Exception:
        pass
    return None, None

def parse_int(val):
    try:
        v = int(str(val).strip())
        if v < 0 or v >= 18446744073709551615:
            return None
        return v
    except Exception:
        return None

cpu_t1, cpu_i1 = read_cpu_sample()

def classify_err(exc):
    if isinstance(exc, socket.timeout) or isinstance(exc, TimeoutError):
        return "timeout"
    if isinstance(exc, ssl.SSLError):
        return "tls_error"
    if isinstance(exc, socket.gaierror):
        return "dns_error"
    if isinstance(exc, urllib.error.URLError):
        reason = exc.reason
        if isinstance(reason, socket.timeout) or isinstance(reason, TimeoutError):
            return "timeout"
        if isinstance(reason, ssl.SSLError):
            return "tls_error"
        if isinstance(reason, socket.gaierror):
            return "dns_error"
        msg = str(reason).lower()
        if "timed out" in msg or "timeout" in msg:
            return "timeout"
        if "ssl" in msg or "tls" in msg or "certificate" in msg:
            return "tls_error"
        if "name or service not known" in msg or "temporary failure in name resolution" in msg or "getaddrinfo" in msg:
            return "dns_error"
        return "connect_error"
    msg = str(exc).lower()
    if "timed out" in msg or "timeout" in msg:
        return "timeout"
    if "ssl" in msg or "tls" in msg or "certificate" in msg:
        return "tls_error"
    return "connect_error"

def probe_one(item):
    ep_id, url, is_api = item
    ctx = ssl.create_default_context()
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        NoRedirect(),
        urllib.request.HTTPSHandler(context=ctx),
    )
    req = urllib.request.Request(
        url,
        method=("GET" if is_api else "HEAD"),
        headers={"User-Agent": "NodalRoute-Diag/1.0", "Accept": "*/*"},
    )
    t0 = time.monotonic()
    try:
        with opener.open(req, timeout=5) as resp:
            status = int(resp.status)
            cf_mit = resp.headers.get("cf-mitigated")
            return {
                "endpoint_id": ep_id,
                "http_status": status,
                "latency_ms": int((time.monotonic() - t0) * 1000),
                "cf_mitigated": (str(cf_mit)[:32] if cf_mit else None),
                "geo_blocked": False,
                "error_kind": None,
            }
    except urllib.error.HTTPError as he:
        status = int(he.code)
        cf_mit = he.headers.get("cf-mitigated") if he.headers else None
        geo = False
        if status in (400, 403) and not cf_mit:
            try:
                snippet = he.read(2048).decode("utf-8", errors="ignore").lower()
                geo = any(m in snippet for m in GEO_MARKERS)
            except Exception:
                geo = False
        return {
            "endpoint_id": ep_id,
            "http_status": status,
            "latency_ms": int((time.monotonic() - t0) * 1000),
            "cf_mitigated": (str(cf_mit)[:32] if cf_mit else None),
            "geo_blocked": geo,
            "error_kind": None,
        }
    except Exception as exc:
        return {
            "endpoint_id": ep_id,
            "http_status": None,
            "latency_ms": None,
            "cf_mitigated": None,
            "geo_blocked": False,
            "error_kind": classify_err(exc),
        }

with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
    probes = list(pool.map(probe_one, FIXED_ENDPOINTS))

cpu_t2, cpu_i2 = read_cpu_sample()
host_cpu_percent = None
if cpu_t1 is not None and cpu_t2 is not None and cpu_i1 is not None and cpu_i2 is not None:
    dt = cpu_t2 - cpu_t1
    di = cpu_i2 - cpu_i1
    if dt > 0 and 0 <= di <= dt:
        host_cpu_percent = round(((dt - di) / dt) * 100.0, 1)

unit_props = {}
if shutil.which("systemctl") and os.path.isdir("/run/systemd/system"):
    try:
        p = subprocess.run(
            [
                "systemctl", "show", "sing-box.service", "--no-pager",
                "-pActiveState", "-pSubState", "-pMainPID", "-pActiveEnterTimestampMonotonic",
            ],
            capture_output=True, text=True, timeout=4,
        )
        if p.returncode == 0:
            for line in p.stdout.splitlines():
                if "=" in line:
                    k, v = line.split("=", 1)
                    unit_props[k] = v.strip()
    except Exception:
        pass

active_state = unit_props.get("ActiveState") or "unknown"
sub_state = unit_props.get("SubState") or "unknown"
main_pid_raw = parse_int(unit_props.get("MainPID"))
main_pid = main_pid_raw if (main_pid_raw is not None and main_pid_raw > 0) else None
process_uptime_secs = None
enter_mono_us = parse_int(unit_props.get("ActiveEnterTimestampMonotonic"))
if active_state == "active" and enter_mono_us is not None and enter_mono_us > 0:
    now_mono_us = time.monotonic_ns() // 1000
    if now_mono_us >= enter_mono_us:
        process_uptime_secs = (now_mono_us - enter_mono_us) // 1_000_000

process_rss_bytes = None
if main_pid is not None:
    try:
        with open(f"/proc/{main_pid}/status", "r", encoding="utf-8") as f:
            for line in f:
                if line.startswith("VmRSS:"):
                    process_rss_bytes = int(line.split()[1]) * 1024
                    break
    except Exception:
        pass

load_avg_1m = None
try:
    with open("/proc/loadavg", "r", encoding="utf-8") as f:
        load_avg_1m = round(float(f.read().split()[0]), 2)
except Exception:
    pass

host_mem_total = None
host_mem_avail = None
try:
    with open("/proc/meminfo", "r", encoding="utf-8") as f:
        for line in f:
            if line.startswith("MemTotal:"):
                host_mem_total = int(line.split()[1]) * 1024
            elif line.startswith("MemAvailable:"):
                host_mem_avail = int(line.split()[1]) * 1024
except Exception:
    pass

host_mem_used_percent = None
if host_mem_total and host_mem_total > 0 and host_mem_avail is not None and host_mem_avail <= host_mem_total:
    host_mem_used_percent = round(((host_mem_total - host_mem_avail) / host_mem_total) * 100.0, 1)

def port_listening(proto, port):
    paths = ["/proc/net/udp", "/proc/net/udp6"] if proto == "hysteria2" else ["/proc/net/tcp", "/proc/net/tcp6"]
    port_hex = f"{port:04X}"
    readable = False
    for path in paths:
        try:
            with open(path, "r", encoding="utf-8") as f:
                lines = f.readlines()[1:]
                readable = True
                for line in lines:
                    cols = line.split()
                    if len(cols) < 4:
                        continue
                    local = cols[1]
                    st = cols[3].upper()
                    if proto != "hysteria2" and st != "0A":
                        continue
                    if ":" in local and local.rsplit(":", 1)[1].upper() == port_hex:
                        return True
        except Exception:
            pass
    return False if readable else None

result = {
    "server": {
        "unit_active_state": active_state[:32],
        "unit_sub_state": sub_state[:32],
        "inbound_port_listening": port_listening(PROTO, PORT),
        "inbound_protocol_family": "udp" if PROTO == "hysteria2" else "tcp",
        "host_cpu_percent": host_cpu_percent,
        "host_cpu_cores": os.cpu_count(),
        "load_avg_1m": load_avg_1m,
        "host_mem_used_percent": host_mem_used_percent,
        "process_rss_bytes": process_rss_bytes,
        "process_uptime_secs": process_uptime_secs,
    },
    "probes": probes,
}
print(json.dumps(result, ensure_ascii=False))
PY
"###;
