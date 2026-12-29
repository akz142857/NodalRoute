"""Generate the M0-only build profile in a hash-verified, temporary upstream tree."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import zipfile

HERE = Path(__file__).resolve().parent


def between(text, start, end):
    begin = text.index(start)
    return text[begin:text.index(end, begin)]


def stage_module(src, env, module, digest):
    # Never edit GOMODCACHE. Fork the exact module zip inside the staging directory.
    info = json.loads(subprocess.check_output(
        ["go", "mod", "download", "-json", module], cwd=src, env=env))
    archive = Path(info["Zip"])
    if hashlib.sha256(archive.read_bytes()).hexdigest() != digest:
        raise SystemExit(f"Unrecognized {module} source archive")
    with zipfile.ZipFile(archive) as z:
        z.extractall(src / "deps")
    path = f"deps/{module}@{info['Version']}"
    with (src / "go.mod").open("a") as mod:
        mod.write(f"\nreplace {module} => ./{path}\n")
    return src / path


def memory_only_tun(src, env):
    tun = stage_module(src, env, "github.com/sagernet/sing-tun",
                       "069b10d0134b8d411759768d3f91e5c61973854465aadbbdb8042a4341d5cf4d")
    (tun / "tun_darwin_gvisor.go").unlink()
    (tun / "tun_darwin.go").write_text("""// NodalRoute M0: no native Darwin interface, shell, or route management.
package tun
import "os"
const PacketOffset = 0
func New(Options) (Tun, error) { return nil, os.ErrPermission }
""")


def disable_dynamic_lookups(src, env):
    # The Darwin Apple TLS backend dynamically resolves an undocumented
    # Network.framework function. Compile only the upstream rejecting stub.
    tls = src / "common/tls"
    for path in tls.glob("apple_client*"):
        if path.name != "apple_client_stub.go":
            path.unlink()
    stub = tls / "apple_client_stub.go"
    text = stub.read_text()
    stub.write_text(text[text.index("package tls"):].replace("on non-Apple platforms", "in M0"))
    # Keep this offline build free of dlsym, including optional memory telemetry.
    sing = stage_module(src, env, "github.com/sagernet/sing",
                        "465952b028c68edf6f09945f2eaaca7be05f1633660ba988503ffa26a8dc765f")
    memory = sing / "common/memory"
    text = (memory / "memory_stub.go").read_text()
    (memory / "memory_darwin.go").write_text(text[text.index("package memory"):])


def inline_router(src):
    # Pinned sing-box forces a process-wide GC after cleaning external rule
    # sets. Mobile policies are compiled inline. Keep upstream behavior for
    # external sets, without forcing a collection on the startup thread.
    router = src / "route/router.go"
    text = router.read_text()
    cleanup = "\t\tfor _, ruleSet := range r.ruleSets {\n\t\t\truleSet.Cleanup()\n\t\t}\n\t\truntime.GC()"
    if text.count(cleanup) != 1:
        raise SystemExit("Review upstream rule-set cleanup and startup GC")
    router.write_text(text.replace(cleanup, cleanup.replace(
        "runtime.GC()", "if len(r.ruleSets) > 0 {\n\t\t\truntime.GC()\n\t\t}")))


def stage(src, env):
    inline_router(src)
    memory_only_tun(src, env)
    disable_dynamic_lookups(src, env)
    # No server or pluggable transports in the iOS library.
    for protocol in ("shadowsocks", "trojan", "vless"):
        for path in (src / "protocol" / protocol).glob("inbound*.go"):
            path.unlink()
    # Link only the WebSocket client, never the generic V2Ray factory.
    (src / "transport/v2raywebsocket/server.go").unlink()
    for protocol in ("trojan", "vless"):
        outbound = src / "protocol" / protocol / "outbound.go"
        text = outbound.read_text()
        call = "v2ray.NewClientTransport(ctx, outbound.dialer, outbound.serverAddr, common.PtrValueOrDefault(options.Transport), outbound.tlsConfig)"
        if text.count(call) != 1:
            raise SystemExit("Review upstream client transport registration")
        text = text.replace('"github.com/sagernet/sing-box/transport/v2ray"', '"github.com/sagernet/sing-box/transport/v2raywebsocket"')
        text = text.replace('if options.Transport != nil {', 'if options.Transport != nil {\n\t\tif options.Transport.Type != "ws" { return nil, E.New("unsupported mobile transport") }')
        outbound.write_text(text.replace(call, "v2raywebsocket.NewClient(ctx, outbound.dialer, outbound.serverAddr, options.Transport.WebsocketOptions, outbound.tlsConfig)"))
    for name in ("v2ray.go", "obfs.go"):
        (src / "transport/sip003" / name).unlink()
    mobile = src / "mobilecore"
    mobile.mkdir()
    config = (src / "experimental/libbox/config.go").read_text()
    # The upstream stub has no working monitor. m0Platform overrides it with nil.
    stub = between(config, "type platformInterfaceStub struct", "type interfaceMonitorStub struct")
    stub = stub.replace("return (*interfaceMonitorStub)(nil)", "return nil")
    (mobile / "mobile.go").write_text((HERE / "mobile.go").read_text() + "\n" + stub)
    shutil.copyfile(HERE.parents[2] / "crates/singbox-compiler/src/ios_profile.json", mobile / "ios_profile.json")
    for name in ("resolver.go", "resolver_test.go", "profile.go", "contract.go", "policy.go", "profile_test.go", "tls_test.go", "selected_test.go", "flow.go", "remote.go", "flow_test.go", "lifetime_test.go", "remote_test.go", "recovery_test.go"):
        shutil.copyfile(HERE / name, mobile / name)
    (src / "internal/m0peer").mkdir(parents=True)
    shutil.copyfile(HERE / "peer.go", src / "internal/m0peer/peer.go")
    shutil.copyfile(HERE / "peer_udp.go", src / "internal/m0peer/peer_udp.go")
    shutil.copyfile(HERE / "peer_test.go", src / "internal/m0peer/peer_test.go")
    (src / "cmd/m0peer").mkdir()
    shutil.copyfile(HERE / "peer_main.go", src / "cmd/m0peer/main.go")
    (src / "cmd/nrm0").mkdir()
    shutil.copyfile(HERE / "main.go", src / "cmd/nrm0/main.go")

    # Do not link macOS system proxy shell commands into an iOS extension.
    settings = src / "common/settings"
    proxy = (settings / "proxy_stub.go").read_text()
    (settings / "proxy_darwin.go").write_text(proxy[proxy.index("package settings"):])
    # No debug HTTP server or runtime profiling. Never silently accept a listener.
    (src / "debug_http.go").write_text("""package box
import (
    "net/http"
    "os"
    "github.com/sagernet/sing-box/option"
)
func startDebugHTTPServer(o option.DebugOptions) (*http.Server, error) {
    if o.Listen != "" { return nil, os.ErrPermission }
    return nil, nil
}
""")
    # Remove the optional power attribution hooks, not the connection manager.
    for path, name, blocks in (("common/dialer/default.go", "d", 2), ("dns/router.go", "r", 1)):
        file = src / path
        source = file.read_text()
        if name == "d":
            source = source[:source.index("func (d *DefaultDialer) dialAttribution(")]
            source = source.replace('\t"slices"\n', '').replace('\t"github.com/sagernet/sing/common/bufio"\n', '')
        for _ in range(blocks):
            hook = between(source, f"\tif {name}.powerManager != nil {{", "\n\t}\n") + "\n\t}\n"
            source = source.replace(hook, "", 1)
        file.write_text("".join(line for line in source.splitlines(True) if "powerreport" not in line))


def disable_process_exec(src, env):
    """Deny syscall.Exec in the iOS build only. Never modify the installed SDK."""
    root = subprocess.check_output(["go", "env", "GOROOT"], text=True, env=env).strip()
    darwin = Path(root) / "src/syscall/syscall_darwin.go"
    if hashlib.sha256(darwin.read_bytes()).hexdigest() != "07eea080aae7b97b37943bb0964594a198c73b8ec35697b2b8912c0323cd129a":
        raise SystemExit("Go syscall source changed. Review the iOS process policy.")
    original = darwin.read_text()
    binding = "\texecveLibc = execve\n"
    if original.count(binding) != 1 or env["GOOS"] != "ios" or env["GOARCH"] != "arm64":
        raise SystemExit("Unexpected Darwin syscall binding or target")
    # Downloaded toolchains live inside the immutable module cache. Use a
    # private GOROOT for the two mobile slices, never overlay the module cache.
    private = src / "ios-go"
    if not private.exists():
        private.mkdir()
        for name in ("bin", "pkg", "lib", "VERSION", "go.env"):
            (private / name).symlink_to(Path(root) / name)
        # Only the disposable syscall package is modified.
        shutil.copytree(Path(root) / "src", private / "src", copy_function=shutil.copyfile)
        deny_metadata(private / "src/syscall")
        (private / "src/syscall/syscall_darwin.go").write_text(original.replace(binding,
            "\t// NodalRoute: no process replacement in the iOS engine.\n"
            "\texecveLibc = func(*byte, **byte, **byte) error { return EPERM }\n"))
    env.update(GOROOT=str(private), GOTOOLCHAIN="local", PATH=str(Path(root) / "bin") + os.pathsep + env["PATH"])


# Only the Go mobile slice has this policy. Swift is responsible for importing
# files and protecting snapshots. Never fabricate inode data or retry via a
# different system interface. The source kit records both original and diff.
METADATA_INPUTS = {
    "zsyscall_darwin_arm64.go": "941547c92d1204cf9666c40299b1685f393cb5546369b9238ec534dcd7a81201",
    "zsyscall_darwin_arm64.s": "2bd188e1529a2aaafebb5d6b9755952794fb53417732e5a4cc81d1f3ff32bce3",
}


def deny_metadata(directory):
    go, asm = (directory / name for name in METADATA_INPUTS)
    for file in (go, asm):
        if hashlib.sha256(file.read_bytes()).hexdigest() != METADATA_INPUTS[file.name]:
            raise ValueError("Review Darwin metadata bindings before upgrading Go")
    source, trampolines = go.read_text(), asm.read_text()
    for name in ("Stat", "Lstat", "Fstat", "fstatat"):
        symbol = "libc_" + name.lower()
        start = source.index("func " + name + "(")
        body = source.index("{", start)
        end = source.index("\n// THIS FILE IS GENERATED", body)
        if symbol + "_trampoline" not in source[body:end]:
            raise ValueError("unexpected Darwin metadata call")
        source = source[:body] + "{\n\treturn EPERM\n}\n" + source[end:]
        stub = f"TEXT ·{symbol}_trampoline(SB),NOSPLIT,$0-0\n\tJMP\t{symbol}(SB)\n"
        if trampolines.count(stub) != 1:
            raise ValueError("unexpected Darwin trampoline")
        trampolines = trampolines.replace(stub, "")
    go.write_text(source)
    asm.write_text(trampolines)
