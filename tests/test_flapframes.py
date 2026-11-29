import os
import random
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "bridge"))
import flapframes as ff  # noqa: E402

HDR = bytes.fromhex("c08c")
CHIP = "528000000000001"
rng = random.Random(1234)
KEY = bytes(rng.randrange(256) for _ in range(128))


def msg(mtype: int, counter: int, length: int, fields: dict) -> bytes:
    m = bytearray(length)
    m[0] = mtype
    m[2:4] = counter.to_bytes(2, "little")
    for off, val in fields.items():
        m[off:off + len(val)] = val
    return bytes(m)


def frame(seq: int, *messages: bytes) -> bytes:
    body = bytearray()
    for m in messages:
        body += bytes([len(m)]) + m
    plain = bytearray([0x01, seq]) + HDR + bytes([0, 0x84]) + body + b"\x00"
    plain[4] = len(plain) - 2
    return bytes(plain[:4]) + bytes(p ^ KEY[i] for i, p in enumerate(plain) if i >= 4)


def movement(counter: int, chip: str = None) -> bytes:
    tag = ff.chip_to_bytes(chip) + b"\x01" if chip else bytes(7)
    return msg(0x13, counter, 30, {16: b"\x00\x00", 18: tag})


class FlapFramesTest(unittest.TestCase):
    def test_chip_roundtrip(self):
        self.assertEqual(ff.bytes_to_chip(ff.chip_to_bytes(CHIP)), CHIP)

    def test_learns_and_decodes_without_known_chips(self):
        dec = ff.FlapDecoder({}, {}, log=lambda *_: None)
        out = dec.handle(frame(1, msg(0x0B, 0, 67, {})))
        self.assertEqual(out[0]["name"], "boot")
        self.assertEqual(out[0]["counter"], 0)
        dec.handle(frame(2, movement(7)))
        dec.handle(frame(3, movement(8)))
        out = dec.handle(frame(4, movement(9, CHIP)))
        self.assertEqual(out[0]["name"], "movement")
        self.assertEqual(out[0]["counter"], 9)
        self.assertEqual(out[0]["chip"], CHIP)
        self.assertEqual(dec.handle(frame(5, movement(10)))[0]["pet"], "none")

    def test_known_chip_names_pet(self):
        dec = ff.FlapDecoder({}, {CHIP: "Cat"}, log=lambda *_: None)
        dec.handle(frame(1, msg(0x0B, 0, 67, {})))
        dec.handle(frame(2, movement(7, CHIP)))
        out = dec.handle(frame(3, movement(8)))
        self.assertEqual(out[0]["pet"], "none")
        out = dec.handle(frame(4, movement(9, CHIP)))
        self.assertEqual(out[0]["pet"], "Cat")

    def test_learns_direction_from_three_kinds(self):
        dec = ff.FlapDecoder({}, {}, log=lambda *_: None)
        dec.handle(frame(1, msg(0x0B, 0, 67, {})))
        seq = [(b"\x01\x01", "In"), (b"\x02\x02", "Status2"), (b"\x00\x00", "Out"), (b"\x02\x01", "LookedIn")]
        out = None
        for i, (d, _) in enumerate(seq):
            out = dec.handle(frame(2 + i, msg(0x13, 7 + i, 30, {16: d})))
        self.assertEqual(out[0]["direction"], "LookedIn")
        out = dec.handle(frame(9, msg(0x13, 20, 30, {16: b"\x01\x01"})))
        self.assertEqual(out[0]["direction"], "In")

    def test_two_directions_are_not_enough(self):
        dec = ff.FlapDecoder({}, {}, log=lambda *_: None)
        dec.handle(frame(1, msg(0x0B, 0, 67, {})))
        dec.handle(frame(2, msg(0x13, 7, 30, {16: b"\x00\x00"})))
        out = dec.handle(frame(3, msg(0x13, 8, 30, {16: b"\x02\x02"})))
        self.assertNotIn("direction", out[0])

    def test_repeated_frame_is_ignored(self):
        dec = ff.FlapDecoder({}, {}, log=lambda *_: None)
        f = frame(1, msg(0x0B, 0, 67, {}))
        self.assertTrue(dec.handle(f))
        self.assertEqual(dec.handle(f), [])

    def test_state_survives_restart(self):
        state = {}
        dec = ff.FlapDecoder(state, {}, log=lambda *_: None)
        dec.handle(frame(1, msg(0x0B, 0, 67, {})))
        dec2 = ff.FlapDecoder(state, {}, log=lambda *_: None)
        out = dec2.handle(frame(2, msg(0x0C, 5, 67, {})))
        self.assertEqual(out[0]["name"], "battery")
        self.assertEqual(out[0]["counter"], 5)


if __name__ == "__main__":
    unittest.main()
