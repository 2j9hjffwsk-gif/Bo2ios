"""Source-level regression cases for the private-server authentication protocol."""
import secrets
import socket
import struct
import unittest

from private_auth import (MAX_PACKET, Reassembler, SequenceWindow, build_hello,
                          build_hello_response, derive_session_key, directional_keys,
                          open_frame, open_hello, open_hello_response, seal_packet)


from usb_join_fallback import authenticate_game, request


class PrivateAuthTests(unittest.TestCase):
    def setUp(self):
        self.key = secrets.token_bytes(32)
        self.client_nonce = secrets.token_bytes(32)
        self.server_nonce = secrets.token_bytes(32)

    def test_hello_requires_valid_mac_and_nonce(self):
        hello = build_hello(self.key, self.client_nonce, b"getinfo challenge")
        self.assertEqual(open_hello(self.key, hello), (self.client_nonce, b"getinfo challenge"))
        tampered = hello[:-33] + bytes((hello[-33] ^ 1,)) + hello[-32:]
        with self.assertRaises(ValueError):
            open_hello(self.key, tampered)
        response = build_hello_response(self.key, self.client_nonce, self.server_nonce, b"infoResponse")
        with self.assertRaises(ValueError):
            open_hello_response(self.key, secrets.token_bytes(32), response)

    def test_direction_and_replay_are_enforced(self):
        session_key = derive_session_key(self.key, self.client_nonce, self.server_nonce)
        client_key, server_key = directional_keys(session_key)
        session_id = self.server_nonce[:16]
        frames, _ = seal_packet(client_key, session_id, 1, 1, b"game packet")
        replay = SequenceWindow()
        self.assertEqual(open_frame(client_key, session_id, replay, frames[0])[3], b"game packet")
        with self.assertRaises(ValueError):
            open_frame(client_key, session_id, replay, frames[0])
        with self.assertRaises(ValueError):
            open_frame(server_key, session_id, SequenceWindow(), frames[0])

    def test_usb_handoff_preserves_hello_and_stream_binding(self):
        hello = build_hello(self.key, self.client_nonce, b"getinfo challenge")
        token = secrets.token_hex(32).encode("ascii")
        writer, reader = socket.socketpair()
        with writer, reader:
            writer.sendall(struct.pack("!HH", 24988, len(hello)) + hello + token)
            self.assertEqual(request(reader), (24988, hello, token))
            writer.sendall(token + b"\n" + b"first frame")
            authenticate_game(reader, token)
            self.assertEqual(reader.recv(11), b"first frame")

    def test_maximum_packet_round_trips(self):
        session_key = derive_session_key(self.key, self.client_nonce, self.server_nonce)
        client_key, _ = directional_keys(session_key)
        session_id = self.server_nonce[:16]
        payload = secrets.token_bytes(MAX_PACKET)
        frames, _ = seal_packet(client_key, session_id, 1, 1, payload)
        self.assertTrue(all(len(frame) <= MAX_PACKET for frame in frames))
        replay = SequenceWindow()
        reassembly = Reassembler()
        result = None
        for frame in reversed(frames):
            result = reassembly.add(*open_frame(client_key, session_id, replay, frame)) or result
        self.assertEqual(result, payload)


if __name__ == "__main__":
    unittest.main()
