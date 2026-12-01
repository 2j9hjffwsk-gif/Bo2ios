"""Authenticated datagram protocol and gateway for private T6 matches."""
from collections import OrderedDict
import hashlib
import hmac
import select
import secrets
import socket
import struct
import time


MAGIC = b"BO2AUTH1"
HELLO = 1
HELLO_RESPONSE = 2
DATA = 3
KEY_SIZE = 32
NONCE_SIZE = 32
SESSION_ID_SIZE = 16
TAG_SIZE = 32
MAX_PACKET = 65507
MAX_SESSIONS = 16
HELLO_HEADER = struct.Struct("!8sB32sH")
RESPONSE_HEADER = struct.Struct("!8sB32s32sH")
DATA_HEADER = struct.Struct("!8sB16sQQIHH")
MAX_CHUNK = MAX_PACKET - DATA_HEADER.size - TAG_SIZE
SESSION_LABEL = b"BO2 private session v1"
CLIENT_LABEL = b"BO2 client to server v1"
SERVER_LABEL = b"BO2 server to client v1"


def _require_size(value, size, name):
    if len(value) != size:
        raise ValueError(f"{name} must be {size} bytes")


def _signed(key, body):
    return body + hmac.digest(key, body, hashlib.sha256)


def _verified_body(key, packet, minimum):
    if len(packet) < minimum + TAG_SIZE:
        raise ValueError("Truncated authenticated packet")
    body, supplied = packet[:-TAG_SIZE], packet[-TAG_SIZE:]
    if not hmac.compare_digest(hmac.digest(key, body, hashlib.sha256), supplied):
        raise ValueError("Invalid packet authenticator")
    return body


def build_hello(pairing_key, client_nonce, payload):
    _require_size(pairing_key, KEY_SIZE, "Pairing key")
    _require_size(client_nonce, NONCE_SIZE, "Client nonce")
    if not 0 < len(payload) <= MAX_PACKET - HELLO_HEADER.size - TAG_SIZE:
        raise ValueError("Invalid hello payload length")
    return _signed(pairing_key, HELLO_HEADER.pack(MAGIC, HELLO, client_nonce, len(payload)) + payload)


def hello_client_nonce(packet):
    """Read the public nonce after validating only the hello's framing."""
    if len(packet) < HELLO_HEADER.size + TAG_SIZE:
        raise ValueError("Truncated hello")
    magic, kind, nonce, size = HELLO_HEADER.unpack_from(packet)
    if magic != MAGIC or kind != HELLO or len(packet) != HELLO_HEADER.size + size + TAG_SIZE:
        raise ValueError("Malformed hello")
    return nonce


def open_hello(pairing_key, packet):
    body = _verified_body(pairing_key, packet, HELLO_HEADER.size)
    magic, kind, nonce, size = HELLO_HEADER.unpack_from(body)
    if magic != MAGIC or kind != HELLO or len(body) != HELLO_HEADER.size + size or not size:
        raise ValueError("Malformed hello")
    return nonce, body[HELLO_HEADER.size:]


def build_hello_response(pairing_key, client_nonce, server_nonce, payload):
    _require_size(pairing_key, KEY_SIZE, "Pairing key")
    _require_size(client_nonce, NONCE_SIZE, "Client nonce")
    _require_size(server_nonce, NONCE_SIZE, "Server nonce")
    if not 0 < len(payload) <= MAX_PACKET - RESPONSE_HEADER.size - TAG_SIZE:
        raise ValueError("Invalid hello response length")
    body = RESPONSE_HEADER.pack(MAGIC, HELLO_RESPONSE, client_nonce, server_nonce, len(payload)) + payload
    return _signed(pairing_key, body)


def open_hello_response(pairing_key, client_nonce, packet):
    body = _verified_body(pairing_key, packet, RESPONSE_HEADER.size)
    magic, kind, echoed, server_nonce, size = RESPONSE_HEADER.unpack_from(body)
    if (magic != MAGIC or kind != HELLO_RESPONSE or
            not hmac.compare_digest(echoed, client_nonce) or
            len(body) != RESPONSE_HEADER.size + size or not size):
        raise ValueError("Malformed hello response")
    return server_nonce, body[RESPONSE_HEADER.size:]


def derive_session_key(pairing_key, client_nonce, server_nonce):
    _require_size(pairing_key, KEY_SIZE, "Pairing key")
    _require_size(client_nonce, NONCE_SIZE, "Client nonce")
    _require_size(server_nonce, NONCE_SIZE, "Server nonce")
    return hmac.digest(pairing_key, SESSION_LABEL + client_nonce + server_nonce, hashlib.sha256)


def directional_keys(session_key):
    _require_size(session_key, KEY_SIZE, "Session key")
    return (hmac.digest(session_key, CLIENT_LABEL, hashlib.sha256),
            hmac.digest(session_key, SERVER_LABEL, hashlib.sha256))


class SequenceWindow:
    """A 64-record replay window that still permits ordinary UDP reordering."""

    def __init__(self):
        self.highest = 0
        self.seen = 0

    def accept(self, sequence):
        if not sequence:
            return False
        if sequence > self.highest:
            shift = sequence - self.highest
            self.seen = 1 if shift >= 64 else ((self.seen << shift) | 1) & ((1 << 64) - 1)
            self.highest = sequence
            return True
        distance = self.highest - sequence
        if distance >= 64 or self.seen & (1 << distance):
            return False
        self.seen |= 1 << distance
        return True


def seal_packet(key, session_id, first_sequence, packet_id, payload):
    _require_size(key, KEY_SIZE, "Traffic key")
    _require_size(session_id, SESSION_ID_SIZE, "Session ID")
    if not 0 < len(payload) <= MAX_PACKET or not first_sequence or not packet_id:
        raise ValueError("Invalid game packet")
    frames = []
    sequence = first_sequence
    for offset in range(0, len(payload), MAX_CHUNK):
        chunk = payload[offset:offset + MAX_CHUNK]
        body = DATA_HEADER.pack(MAGIC, DATA, session_id, sequence, packet_id,
                                len(payload), offset, len(chunk)) + chunk
        frames.append(_signed(key, body))
        sequence += 1
    return frames, sequence


def open_frame(key, session_id, replay, frame):
    body = _verified_body(key, frame, DATA_HEADER.size)
    magic, kind, supplied_id, sequence, packet_id, total, offset, size = DATA_HEADER.unpack_from(body)
    if (magic != MAGIC or kind != DATA or not hmac.compare_digest(supplied_id, session_id) or
            not packet_id or not 0 < total <= MAX_PACKET or offset >= total or
            offset % MAX_CHUNK or size != min(MAX_CHUNK, total - offset) or
            len(body) != DATA_HEADER.size + size):
        raise ValueError("Malformed authenticated frame")
    if not replay.accept(sequence):
        raise ValueError("Replayed authenticated frame")
    return packet_id, total, offset, body[DATA_HEADER.size:]


class Reassembler:
    """Bounded packet reassembly for the at-most-two authenticated fragments."""

    def __init__(self):
        self.pending = OrderedDict()

    def add(self, packet_id, total, offset, chunk):
        entry = self.pending.get(packet_id)
        if entry is None:
            if len(self.pending) >= 8:
                self.pending.popitem(last=False)
            entry = self.pending[packet_id] = (total, {})
        elif entry[0] != total:
            del self.pending[packet_id]
            raise ValueError("Changed packet length")
        pieces = entry[1]
        if offset in pieces:
            del self.pending[packet_id]
            raise ValueError("Duplicate packet fragment")
        pieces[offset] = chunk
        expected = (total + MAX_CHUNK - 1) // MAX_CHUNK
        if len(pieces) != expected:
            return None
        packet = b"".join(pieces[position] for position in range(0, total, MAX_CHUNK))
        del self.pending[packet_id]
        if len(packet) != total:
            raise ValueError("Incomplete packet fragments")
        return packet


class _Session:
    def __init__(self, client, client_nonce, query, pairing_key, upstream):
        self.client = client
        self.hello_client = client
        self.client_nonce = client_nonce
        self.query = query
        self.server_nonce = secrets.token_bytes(NONCE_SIZE)
        self.session_id = self.server_nonce[:SESSION_ID_SIZE]
        session_key = derive_session_key(pairing_key, client_nonce, self.server_nonce)
        self.receive_key, self.send_key = directional_keys(session_key)
        self.upstream = upstream
        self.replay = SequenceWindow()
        self.reassembly = Reassembler()
        self.send_sequence = 1
        self.send_packet = 1
        self.reply = None
        self.last_activity = time.monotonic()

    def close(self):
        self.upstream.close()


def serve(bind_address, public_port, upstream_port, pairing_key):
    """Expose one loopback game server through authenticated UDP sessions."""
    _require_size(pairing_key, KEY_SIZE, "Pairing key")
    public = socket.socket(type=socket.SOCK_DGRAM)
    public.bind((str(bind_address), public_port))
    public.setblocking(False)
    sessions = {}
    hellos = {}
    upstreams = {}
    print(f"Authenticated gateway listening on {bind_address}:{public_port}", flush=True)

    def remove(session):
        sessions.pop(session.session_id, None)
        hellos.pop(session.client_nonce, None)
        upstreams.pop(session.upstream, None)
        session.close()

    try:
        while True:
            now = time.monotonic()
            for session in list(sessions.values()):
                lifetime = 900 if session.reply is not None else 5
                if now - session.last_activity > lifetime:
                    remove(session)
            readable = select.select([public, *upstreams], [], [], .5)[0]
            for source in readable:
                if source is public:
                    packet, client = public.recvfrom(MAX_PACKET)
                    if packet.startswith(MAGIC + bytes((HELLO,))):
                        try:
                            client_nonce, query = open_hello(pairing_key, packet)
                        except ValueError:
                            continue
                        prior = hellos.get(client_nonce)
                        if prior is not None:
                            if prior.hello_client == client and hmac.compare_digest(prior.query, query):
                                prior.last_activity = now
                                if prior.reply is not None:
                                    public.sendto(prior.reply, client)
                                else:
                                    prior.upstream.send(query)
                            continue
                        if len(sessions) >= MAX_SESSIONS:
                            continue
                        upstream = socket.socket(type=socket.SOCK_DGRAM)
                        try:
                            upstream.connect(("127.0.0.1", upstream_port))
                            upstream.setblocking(False)
                            upstream.send(query)
                        except BaseException:
                            upstream.close()
                            raise
                        session = _Session(client, client_nonce, query, pairing_key, upstream)
                        sessions[session.session_id] = session
                        hellos[client_nonce] = session
                        upstreams[upstream] = session
                        continue
                    if len(packet) < DATA_HEADER.size + TAG_SIZE:
                        continue
                    try:
                        magic, kind, session_id = struct.unpack_from("!8sB16s", packet)
                    except struct.error:
                        continue
                    session = sessions.get(session_id) if magic == MAGIC and kind == DATA else None
                    if session is None or session.reply is None:
                        continue
                    try:
                        fragment = open_frame(session.receive_key, session.session_id,
                                              session.replay, packet)
                        game_packet = session.reassembly.add(*fragment)
                    except ValueError:
                        continue
                    session.client = client
                    session.last_activity = now
                    if game_packet is not None:
                        session.upstream.send(game_packet)
                else:
                    session = upstreams[source]
                    try:
                        game_packet = source.recv(MAX_PACKET)
                    except (ConnectionRefusedError, ConnectionResetError):
                        continue
                    session.last_activity = now
                    if session.reply is None:
                        session.reply = build_hello_response(pairing_key, session.client_nonce,
                                                             session.server_nonce, game_packet)
                        public.sendto(session.reply, session.client)
                        continue
                    frames, session.send_sequence = seal_packet(
                        session.send_key, session.session_id, session.send_sequence,
                        session.send_packet, game_packet)
                    session.send_packet += 1
                    for frame in frames:
                        public.sendto(frame, session.client)
    finally:
        public.close()
        for session in list(sessions.values()):
            session.close()
