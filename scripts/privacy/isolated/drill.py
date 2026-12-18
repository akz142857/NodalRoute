"""Two disposable, internal-only Docker namespaces. No host mounts or host routing changes."""
from contextlib import ExitStack
from pathlib import Path
import select
import subprocess
from uuid import uuid4

base = Path(__file__).resolve().parent
network = "nr-test-" + uuid4().hex[:10]
client, server = network + "-app", network + "-peer"


def docker(*parts, data=None):
    return subprocess.check_output(["docker", *parts], input=data, text=True, timeout=25).strip()


def run(container, script):
    return docker("exec", container, "sh", "-ec", script)


def wait_line(process, finish):
    while True:
        if not select.select([process.stdout], [], [], 20)[0]:
            raise TimeoutError(f"waiting for {finish}")
        line = process.stdout.readline().decode()
        if not line:
            raise RuntimeError(f"process ended before {finish}")
        print(line.strip(), flush=True)
        if line.strip() == finish:
            return


with ExitStack() as clean:
    docker("network", "create", "--internal", "--ipv6", "--subnet", "192.0.2.0/24",
           "--subnet", "fd42:42::/64", network)
    clean.callback(docker, "network", "rm", network)
    keys = {}
    for name, suffix in [(client, "10"), (server, "20")]:
        docker("run", "-d", "--name", name, "--network", network, "--read-only",
               "--tmpfs", "/tmp:rw,noexec,nosuid", "--security-opt", "no-new-privileges",
               "--ip", "192.0.2." + suffix, "--ip6", "fd42:42::" + suffix, "--cap-drop", "ALL",
               "--cap-add", "NET_ADMIN", "--cap-add", "NET_RAW", "--cap-add", "NET_BIND_SERVICE",
               "nodalroute-privacy-lab:local", "sleep", "150")
        clean.callback(docker, "rm", "-f", name)
        keys[name] = run(name, "umask 077; wg genkey >/tmp/key; wg pubkey </tmp/key")
    run(server, f"""ip addr add 198.51.100.20/32 dev lo
ip -6 addr add 2001:db8:42::20/128 dev lo
ip link add wg0 type wireguard
wg set wg0 private-key /tmp/key listen-port 51820 peer {keys[client]} allowed-ips 172.19.0.1/32,fd00::1/128
ip addr add 172.19.0.2/30 dev wg0
ip -6 addr add fd00::2/126 dev wg0 nodad
ip link set wg0 up""")
    run(client, """ip route add 198.51.100.20/32 via 192.0.2.20 dev eth0 metric 800
ip -6 route add 2001:db8:42::20/128 via fd42:42::20 dev eth0 metric 800""")
    setup = f"""set -eu
ip link add wg0 type wireguard
wg set wg0 private-key /tmp/key fwmark 51820 peer {keys[server]} endpoint 192.0.2.20:51820 allowed-ips 198.51.100.20/32,2001:db8:42::20/128
ip addr add 172.19.0.1/30 dev wg0
ip -6 addr add fd00::1/126 dev wg0 nodad
ip link set wg0 up
ip route add 198.51.100.20/32 dev wg0 metric 10
ip -6 route add 2001:db8:42::20/128 dev wg0 metric 10
"""
    for target, file in [(client,"client.py"),(client,"lock.nft"),(server,"peer.py"),(client,"tunnel.sh")]:
        source = setup if file == "tunnel.sh" else (base / file).read_text()
        docker("exec", "-i", target, "sh", "-c", "cat >/tmp/" + file, data=source)

    def start(name, file):
        p = subprocess.Popen(["docker", "exec", "-i", name, "python3", "-u", "/tmp/" + file],
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE, bufsize=0)
        clean.callback(p.kill)
        return p

    peer = start(server, "peer.py")
    wait_line(peer, "READY")
    test = start(client, "client.py")
    wait_line(test, "BEGIN CAPTURE")
    def capture(name):
        docker("exec", "-d", server, "sh", "-c",
               f"echo $$ >/tmp/pid; exec tcpdump -Z root -i eth0 -Q in -nn -U -w /tmp/{name}.pcap 'tcp or udp' 2>/tmp/{name}.log")
        run(server, f"timeout 5 sh -c 'until grep -q listening /tmp/{name}.log; do sleep .1; done'")

    def finish(name):
        run(server, f"""sleep 1; kill -INT "$(cat /tmp/pid)"
timeout 5 sh -c 'until grep -q "^0 packets dropped" /tmp/{name}.log; do sleep .1; done'""")
        print(run(server, f"cat /tmp/{name}.log; wc -c /tmp/{name}.pcap"))

    capture("proof")
    test.stdin.write(b"go\n")
    wait_line(test, "END CAPTURE")
    finish("proof")
    frames = len(run(server, "tcpdump -Z root -nn -r /tmp/proof.pcap").splitlines())
    clear = len(run(server, "tcpdump -Z root -nn -r /tmp/proof.pcap 'not (udp and dst port 51820)'").splitlines())
    assert int(frames) > 0 and int(clear) == 0, (frames, clear)
    print("uplink frames", frames, "unexpected TCP/UDP", clear)
    capture("control")
    test.stdin.write(b"release\n")
    wait_line(test, "release control 6 delivered")
    assert test.wait(timeout=10) == 0
    finish("control")
    for family in ("ip", "ip6"):
        for service in ("tcp dst port 9443", "udp dst port 9999", "udp dst port 53"):
            assert run(server, f"tcpdump -Z root -nn -r /tmp/control.pcap '{family} and {service}'"), (family, service)
    print("capture control: IPv4 and IPv6 TCP, UDP and DNS visible after release")
