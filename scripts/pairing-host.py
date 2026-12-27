"""LAN companion for the Android debug QR experiment. Requires Python 3.10+, OpenSSL and qrcode[pil]."""

import argparse
import base64
import contextlib
import fcntl
import hmac
import ipaddress
import os
from pathlib import Path
import re
import secrets
import select
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import termios
import time

DEVICE = re.compile("[a-f0-9]{64}")
TTL = 300


def certificate(folder, ip):
    cert, key = folder / "cert.pem", folder / "key.pem"
    try:
        subprocess.run([
            "openssl", "req", "-new", "-x509", "-newkey", "ec",
            "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "1",
            "-keyout", key, "-out", cert, "-subj", "/CN=Tasty Pairing Lab",
            "-addext", f"subjectAltName=IP:{ip}",
        ], check=True, stderr=subprocess.DEVNULL)
        der = ssl.PEM_cert_to_DER_cert(cert.read_text())
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(cert, key)
    finally:
        key.unlink(missing_ok=True)
        cert.unlink(missing_ok=True)
    return tls, base64.urlsafe_b64encode(der).decode("ascii")


def approve(listener, tls, ticket, expires, own_ids):
    while time.time() < expires:
        listener.settimeout(max(0.1, expires - time.time()))
        client, _ = listener.accept()
        with client:
            client.settimeout(5)
            try:
                channel = tls.wrap_socket(client, server_side=True)
            except OSError:
                continue
            with channel:
                try:
                    with channel.makefile("rb") as reader:
                        line = reader.readline(150)
                except OSError:
                    continue
                match = re.fullmatch(rb"pair-v1 ([a-f0-9]{64}) ([a-f0-9]{64})\n", line)
                if not match or not hmac.compare_digest(match[1], ticket.encode()):
                    continue
                peer = match[2].decode("ascii")
                if peer in own_ids:
                    channel.sendall(b"N")
                    raise SystemExit("Rejected or expired")
                # Drop typed-ahead input so an early "yes" cannot approve an unseen number.
                termios.tcflush(sys.stdin, termios.TCIFLUSH)
                print(f"Compare this device number on Android: {peer[:12]}", flush=True)
                print("Type yes to approve, anything else to reject.", flush=True)
                ready, _, _ = select.select([sys.stdin], [], [], max(0, expires - time.time()))
                if ready and sys.stdin.readline().strip() == "yes" and time.time() < expires:
                    channel.sendall(b"Y")
                    return peer
                channel.sendall(b"N")
                raise SystemExit("Rejected or expired")
    raise SystemExit("Invitation expired")


def invite(state, ip, udp, server, host):
    try:
        import qrcode
    except ImportError:
        raise SystemExit("qrcode is not installed: pip install 'qrcode[pil]'") from None
    with tempfile.TemporaryDirectory(dir=state, prefix="invite-") as tmp, socket.socket() as listener:
        folder = Path(tmp)
        tls, pin = certificate(folder, ip)
        listener.bind((ip, 0))
        listener.listen(4)
        expires = int(time.time()) + TTL
        ticket = secrets.token_hex(32)
        payload = "|".join(["tasty-pair-v1", ip, str(udp), server, host,
                            str(listener.getsockname()[1]), str(expires), ticket, pin])
        image = folder / "invitation.png"
        qrcode.make(payload).save(image)
        print(f"PC {host[:12]} - Scan within {TTL}s: {image}", flush=True)
        return approve(listener, tls, ticket, expires, (server, host))


@contextlib.contextmanager
def child(command):
    process = subprocess.Popen(command, stdin=subprocess.PIPE, text=True)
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


def stop(signum, _frame):
    # Unwind normally so the invitation folder and the child processes are cleaned up.
    raise SystemExit(128 + signum)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ip", type=ipaddress.IPv4Address,
                        help="private IPv4 address of this PC that the phone can reach")
    parser.add_argument("--bin", type=Path, default=Path("target/debug"),
                        help="folder with tasty-rendezvous and p2p-link (default: %(default)s)")
    parser.add_argument("--state", type=Path, required=True,
                        help="private folder (0700) for keys and the approved phone, outside the checkout")
    parser.add_argument("--port", type=int, default=43478,
                        help="first of two consecutive UDP ports (default: %(default)s)")
    parser.add_argument("--resume", action="store_true",
                        help="skip the invitation and use the last approved phone")
    args = parser.parse_args()
    if not any(args.ip in ipaddress.ip_network(cidr) for cidr in
               ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]):
        parser.error("Use a private LAN address")
    # The phone's invitation parser refuses these addresses.
    if args.ip.packed[-1] in (0, 255):
        parser.error("Use a host address that does not end in .0 or .255")
    if not 1024 <= args.port <= 65534:
        parser.error("Reserve two consecutive unprivileged UDP ports")
    bins = args.bin.resolve()
    server_bin, demo = bins / "tasty-rendezvous", bins / "p2p-link"
    if not server_bin.is_file() or not demo.is_file():
        parser.error(f"tasty-rendezvous or p2p-link is missing in {bins}. Build both:\n"
                     "  cargo build -p tasty-net-demo --bin p2p-link --locked\n"
                     "  cargo build -p tasty-net-rendezvous --bin tasty-rendezvous --locked")
    if not args.resume and not sys.stdin.isatty():
        parser.error("Approving a new phone needs an interactive terminal on stdin")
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
        raise SystemExit("No approved phone in this state directory")
    ip, udp = str(args.ip), args.port
    server = subprocess.check_output([server_bin, "keygen", "--dir", state / "server"], text=True).split()[-1]
    host = subprocess.check_output([demo, "--id", "--key-dir", state / "pc"], text=True).strip().split("=")[-1]
    if not DEVICE.fullmatch(server) or not DEVICE.fullmatch(host):
        raise SystemExit("Invalid server or PC identity")
    if args.resume:
        peer = record.read_text().strip()
        if not DEVICE.fullmatch(peer):
            raise SystemExit("Invalid stored peer")
    else:
        peer = invite(state, ip, udp, server, host)
        (state / "approved.new").write_text(peer)
        (state / "approved.new").replace(record)
    (state / "allow").write_text(f"{host}\n{peer}\n")
    config = state / "rendezvous.toml"
    config.write_text(f'''key_dir = "server"
[listen]
primary = "{ip}:{udp}"
alternate_port = {udp+1}
[advertise]
primary_ip = "{ip}"
[access]
policy = "allowlist"
file = "allow"
''')
    with child([server_bin, "--config", config]) as srv:
        with child([demo, "--listen", "--key-dir", state / "pc", "--peer", peer,
                    "--server", f"{ip}:{udp}", "--server-key", server]) as pc:
            while srv.poll() is None and pc.poll() is None:
                time.sleep(0.2)
            raise SystemExit("A demo process stopped")


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGHUP, stop)
    try:
        main()
    except KeyboardInterrupt:
        pass
    except TimeoutError:
        raise SystemExit("Invitation expired") from None
