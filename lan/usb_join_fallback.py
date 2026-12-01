"""Serve the iOS Join fallback through usbmuxd and a configured private game gateway."""
import argparse
from contextlib import closing
from ipaddress import IPv4Address, IPv4Network
import plistlib
import re
import secrets
import select
import socket
import struct
import time

from private_auth import HELLO_RESPONSE, MAGIC, MAX_PACKET, hello_client_nonce


REQUEST = struct.Struct("!HH")  # game port, authenticated hello length
PRIVATE_NETWORKS = tuple(map(IPv4Network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))


def usb_devices(mux):
    conn, response = mux({"MessageType": "ListDevices"})
    with closing(conn):
        devices = [(entry["DeviceID"], entry["Properties"]["SerialNumber"])
                   for entry in response["DeviceList"]
                   if entry["Properties"]["ConnectionType"] == "USB"]
    return devices


def paired_target(devices, paired_device):
    return devices[0] if len(devices) == 1 and devices[0][1] == paired_device else None


def open_listener(mux, device, port):
    conn, status = mux({"MessageType": "Connect", "DeviceID": device,
                        "PortNumber": socket.htons(port)})
    if status.get("Number") == 0:
        conn.settimeout(2)
        return conn
    conn.close()
    return None


def request(control):
    deadline = time.monotonic() + 2

    def read_exact(size):
        data = bytearray()
        while len(data) < size:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("Incomplete fallback request")
            control.settimeout(remaining)
            part = control.recv(size - len(data))
            if not part:
                raise ValueError("Incomplete fallback request")
            data.extend(part)
        return bytes(data)

    port, size = REQUEST.unpack(read_exact(REQUEST.size))
    if port not in (24985, 24988) or not 0 < size <= MAX_PACKET:
        raise ValueError("Malformed fallback request")
    hello = read_exact(size)
    hello_client_nonce(hello)
    token = read_exact(64)
    if not re.fullmatch(rb"[0-9a-f]{64}", token):
        raise ValueError("Malformed game session token")
    return port, hello, token


def authenticate_game(game, expected_token):
    data = bytearray()
    deadline = time.monotonic() + 90
    while len(data) < 65:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        game.settimeout(remaining)
        part = game.recv(65 - len(data))
        if not part:
            break
        data.extend(part)
    if len(data) != 65 or data[-1:] != b"\n" or not secrets.compare_digest(data[:-1], expected_token):
        raise ValueError("Game stream session token did not match")
    game.settimeout(2)


def confirm(udp, hello):
    client_nonce = hello_client_nonce(hello)
    udp.settimeout(.45)
    for _ in range(3):
        udp.send(hello)
        try:
            packet = udp.recv(MAX_PACKET)
        except socket.timeout:
            continue
        if (packet.startswith(MAGIC + bytes((HELLO_RESPONSE,)) + client_nonce) and
                len(packet) <= MAX_PACKET):
            return packet
    raise TimeoutError("No matching authenticated gateway response")


def pump(game, udp):
    buffered = bytearray()
    while True:
        ready = select.select([game, udp], [], [], 90)[0]
        if not ready:
            return
        if game in ready:
            part = game.recv(65536)
            if not part:
                return
            buffered.extend(part)
            while len(buffered) >= 2:
                size, = struct.unpack_from("!H", buffered)
                if not 0 < size <= MAX_PACKET:
                    raise ValueError("Malformed game frame")
                if len(buffered) < size + 2:
                    break
                udp.send(buffered[2:2 + size])
                del buffered[:2 + size]
        if udp in ready:
            reply = udp.recv(MAX_PACKET)
            if reply:
                game.sendall(struct.pack("!H", len(reply)) + reply)


SESSION_GRACE = 120  # seconds a verified session waits for the game stream to return


def verify(control, gateway):
    """Forward one Join query and retain its gateway socket for authenticated game frames."""
    udp = socket.socket(type=socket.SOCK_DGRAM)
    try:
        with control:
            port, hello, token = request(control)
            udp.connect((str(gateway), port))
            control.sendall(confirm(udp, hello))
    except BaseException:
        udp.close()
        raise
    return udp, port, token


def serve(mux, gateway, paired_device):
    prior = None
    session = None  # gateway socket, game port, deadline, stable device ID and stream token

    def end_session(reason):
        nonlocal session
        if session:
            session["udp"].close()
            print("USB session ended:", reason, flush=True)
        session = None

    print("USB Join fallback polling for the paired wired target", flush=True)
    while True:
        try:
            devices = usb_devices(mux)
            target = paired_target(devices, paired_device)
            device = target[0] if target is not None else None
            if (device is not None) != prior:
                prior = device is not None
                print("Paired wired target available" if prior else "Waiting for the paired wired target", flush=True)
            if session and devices and (len(devices) != 1 or devices[0][1] != session["device"]):
                end_session("wired target changed")
            control = open_listener(mux, device, 19469) if device is not None else None
            if control is not None:
                # A fresh Join query always replaces the previous session.
                end_session("new Join request")
                udp, port, token = verify(control, gateway)
                session = {"udp": udp, "port": port, "deadline": time.monotonic() + SESSION_GRACE,
                           "device": target[1], "token": token}
                print("Forwarded signed gateway response, awaiting game", port, flush=True)
            elif session and device is not None:
                # The same gateway socket is reused after a cable or stream drop,
                # but only for the paired device and the app session that verified it.
                game = open_listener(mux, device, 19470)
                if game is not None:
                    with game:
                        authenticate_game(game, session["token"])
                        print("USB game connected", session["port"], flush=True)
                        try:
                            pump(game, session["udp"])
                        finally:
                            session["deadline"] = time.monotonic() + SESSION_GRACE
                    print("USB game stream closed, waiting to reconnect", session["port"], flush=True)
        except (ValueError, KeyError, struct.error, plistlib.InvalidFileException) as error:
            print("USB fallback:", error, flush=True)
            end_session("invalid data")
            time.sleep(.5)
        except OSError as error:
            print("USB fallback:", error, flush=True)
            time.sleep(.5)
        if session and time.monotonic() > session["deadline"]:
            end_session("game did not reconnect")
        time.sleep(.15 if session else .2 if prior else 1)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("gateway", type=IPv4Address)
    parser.add_argument("--device", required=True, metavar="UDID",
                        help="stable usbmux SerialNumber of the trusted iPhone")
    args = parser.parse_args()
    if not any(args.gateway in network for network in PRIVATE_NETWORKS):
        parser.error("Supply the private IPv4 address of the BO2 gateway")
    from usb_mux import mux
    socket.setdefaulttimeout(2)
    serve(mux, args.gateway, args.device)
