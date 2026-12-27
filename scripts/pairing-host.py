"""PC side of the QR pairing demo: shows an invitation, then serves the approved device.

Requires Linux and Python 3.10+. With qrcode[pil] the invitation is also written as a QR code.
"""

import argparse
import contextlib
import fcntl
import ipaddress
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time

DEVICE = re.compile("[a-f0-9]{64}")


def draw(text, image):
    try:
        import qrcode
    except ImportError:
        print("qrcode is not installed (pip install 'qrcode[pil]'): no QR code, use the text above",
              flush=True)
        return
    qrcode.make(text).save(image)
    print(f"Scan: {image}", flush=True)


def pair(state, pair_bin, server_args):
    """Run one pairing; the device ID of the approved device."""
    command = [pair_bin, "--host", "--key-dir", state / "pc", "--state", state / "paired",
               "--name", os.uname().nodename, *server_args]
    # The answer is typed into p2p-pair itself: it inherits stdin.
    with tempfile.TemporaryDirectory(dir=state, prefix="invite-") as tmp, \
            child(command, stdout=subprocess.PIPE) as host:
        for line in host.stdout:
            print(line, end="", flush=True)
            if match := re.match(r"host invitation text=(\S+) ", line):
                draw(match[1], Path(tmp) / "invitation.png")
            elif line.startswith("host request code="):
                print("Compare the code with the other device. Type yes to approve, "
                      "anything else to reject.", flush=True)
            elif match := re.match(r"host paired peer=(\S+)", line):
                peer = match[1]
                if host.wait() != 0 or not DEVICE.fullmatch(peer):
                    break
                return peer
    raise SystemExit("No device was paired")


@contextlib.contextmanager
def child(command, **options):
    process = subprocess.Popen(command, text=True, **options)
    try:
        yield process
    finally:
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()


@contextlib.contextmanager
def local_server(state, server_bin, address, port, allowed):
    """A rendezvous server on this PC that takes `allowed`, or every device when it is empty."""
    access = 'policy = "everyone"'
    if allowed:
        (state / "allow").write_text("".join(f"{device}\n" for device in allowed))
        access = 'policy = "allowlist"\nfile = "allow"'
    config = state / "rendezvous.toml"
    config.write_text(f'''key_dir = "server"
[listen]
primary = "{address}:{port}"
alternate_port = {port + 1}
[advertise]
primary_ip = "{address}"
[access]
{access}
''')
    with child([server_bin, "--config", config], stdin=subprocess.DEVNULL) as server:
        yield server


def stop(signum, _frame):
    # Unwind normally so the invitation folder and the child processes are cleaned up.
    raise SystemExit(128 + signum)


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("ip", nargs="?", type=ipaddress.IPv4Address,
                        help="run a rendezvous server on this IPv4 address of this PC")
    parser.add_argument("--server", metavar="IP:PORT",
                        help="use this rendezvous server instead of running one")
    parser.add_argument("--server-key", metavar="ID", help="public key of --server")
    parser.add_argument("--bin", type=Path, default=Path("target/debug"),
                        help="folder with the built programs (default: %(default)s)")
    parser.add_argument("--state", type=Path, required=True,
                        help="private folder (0700) for keys and the approved device, outside the checkout")
    parser.add_argument("--port", type=int, default=43478,
                        help="first of two consecutive UDP ports of the server on this PC (default: %(default)s)")
    parser.add_argument("--resume", action="store_true",
                        help="skip the invitation and use the last approved device")
    args = parser.parse_args()
    if (args.ip is None) == (args.server is None) or (args.server is None) != (args.server_key is None):
        parser.error("Give the address of this PC, or --server with --server-key")
    if not 1024 <= args.port <= 65534:
        parser.error("Reserve two consecutive unprivileged UDP ports")
    bins = args.bin.resolve()
    server_bin, pair_bin, link_bin = (bins / n for n in ("tasty-rendezvous", "p2p-pair", "p2p-link"))
    needed = [pair_bin, link_bin] + ([server_bin] if args.ip else [])
    if missing := [b.name for b in needed if not b.is_file()]:
        parser.error(f"{', '.join(missing)} missing in {bins}. Build them:\n"
                     "  cargo build -p tasty-net-demo --bin p2p-pair --bin p2p-link --locked\n"
                     "  cargo build -p tasty-net-rendezvous --bin tasty-rendezvous --locked")
    os.umask(0o077)
    state = args.state.resolve()
    state.mkdir(mode=0o700, parents=True, exist_ok=True)
    if state.stat().st_mode & 0o077:
        parser.error("Use a dedicated private directory (0700)")
    # Hold the lock until the process exits, so the descriptor is never closed here.
    lock = os.open(state, os.O_RDONLY)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        raise SystemExit("Another run is using this state directory") from None
    # A killed run can leave its invitation folder behind.
    for stale in state.glob("invite-*"):
        shutil.rmtree(stale)
    record = state / "approved"
    if args.resume and not record.is_file():
        raise SystemExit("No approved device in this state directory")
    pc = subprocess.check_output([link_bin, "--id", "--key-dir", state / "pc"], text=True)
    pc = pc.strip().split("=")[-1]
    if args.ip:
        address, key = f"{args.ip}:{args.port}", subprocess.check_output(
            [server_bin, "keygen", "--dir", state / "server"], text=True).split()[-1]
    else:
        address, key = args.server, args.server_key
    if not DEVICE.fullmatch(key) or not DEVICE.fullmatch(pc):
        raise SystemExit("Invalid server or PC identity")
    server_args = ["--server", address, "--server-key", key]

    def server(allowed):
        if args.ip:
            return local_server(state, server_bin, args.ip, args.port, allowed)
        return contextlib.nullcontext()

    if args.resume:
        peer = record.read_text().strip()
        if not DEVICE.fullmatch(peer):
            raise SystemExit("Invalid stored device")
    else:
        # The device that will scan is not known yet, so this server takes every device.
        with server([]):
            peer = pair(state, pair_bin, server_args)
        (state / "approved.new").write_text(peer)
        (state / "approved.new").replace(record)
    # The pipe stays open and silent: p2p-link ends when its stdin does.
    with server([pc, peer]) as srv, \
            child([link_bin, "--listen", "--key-dir", state / "pc", "--peer", peer, *server_args],
                  stdin=subprocess.PIPE) as link:
        while link.poll() is None and (srv is None or srv.poll() is None):
            time.sleep(0.2)
        raise SystemExit("A demo process stopped")


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGHUP, stop)
    try:
        main()
    except KeyboardInterrupt:
        pass
