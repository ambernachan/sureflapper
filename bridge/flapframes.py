"""Decoder for SureFlap Connect frames in the multi-message layout.

Some flaps (seen on a Microchip Cat Flap Connect, iDSCF, paired with the
ESP32-C6 hub) do not send upstream's single "register report" frames. Their
data frames carry one or more messages in the layout pethublocal documents:

    frame:   01 seq H0 H1 | len2 op | L1 msg1(L1 bytes) | [L2 msg2 ...] | chk
    message: type 00 counter(2, LE) time(4) ... (pethublocal "value[]")

All bytes from offset 4 are XORed with a keystream that is fixed per position
within one pairing session (H0 H1). Nothing here knows the keystream: it is
learned from bytes whose plain value is known:

  * len2 = frame length - 2, op = 0x84 (same as upstream)
  * the first data frame of a session is a boot message: type 0x0b, counter 0,
    one message filling the frame
  * the last message's length follows from the frame length
  * a pet movement (type 0x13) carries the pet's chip at message bytes 18..24
    (6 bytes little-endian country<<38 | national, then 0x01 for FDX-B);
    chip numbers from the config (pets_by_chip) give those key bytes

Decoded fields are reported only where every key byte is known. Message
layouts follow pethublocal (pethubpacket.py, pethubconst.py).
"""
from __future__ import annotations

from typing import Dict, List, Optional

MSG_NAMES = {
    0x00: "ack", 0x01: "query", 0x07: "time", 0x09: "update", 0x0B: "boot",
    0x0C: "battery", 0x0D: "lockstate", 0x10: "boot2", 0x11: "tag/lock",
    0x12: "curfew", 0x13: "movement", 0x16: "msg16",
}
# pethublocal CatFlapDirection, value = (msg[16] << 8) | msg[17]
DIRECTIONS = {0x0000: "Out", 0x0101: "In", 0x0201: "LookedIn", 0x0200: "LookedOut",
              0x0202: "Status2", 0x0102: "Status1"}
TAG_FDXB = 0x01
TAG_EMPTY = (0x00, 0x07)


def chip_to_bytes(chip: str) -> bytes:
    """'528000000000001' -> 6 bytes little-endian (country 10 bits, national 38 bits)."""
    country, national = int(chip[:3]), int(chip[3:])
    return ((country << 38) | national).to_bytes(6, "little")


def bytes_to_chip(b: bytes) -> str:
    v = int.from_bytes(b[:6], "little")
    return f"{v >> 38:03d}{v & ((1 << 38) - 1):012d}"


class Session:
    """Keystream bytes for one pairing session, by absolute frame position."""

    def __init__(self, data: Optional[dict] = None):
        data = data or {}
        self.k: Dict[int, int] = {int(i): v for i, v in data.get("k", {}).items()}
        self.booted: bool = bool(data.get("booted", False))
        self.tags: Dict[str, Dict[str, int]] = data.get("tags", {})
        self.dirs: Dict[str, List[str]] = data.get("dirs", {})

    def to_json(self) -> dict:
        return {"k": {str(i): v for i, v in sorted(self.k.items())}, "booted": self.booted,
                "tags": self.tags, "dirs": self.dirs}

    def known(self, *pos: int) -> bool:
        return all(p in self.k for p in pos)

    def plain(self, b: bytes, pos: int) -> Optional[int]:
        return b[pos] ^ self.k[pos] if pos in self.k else None

    def set(self, pos: int, val: int) -> bool:
        if self.k.get(pos) == val:
            return False
        self.k[pos] = val
        return True


class FlapDecoder:
    def __init__(self, state: dict, pets_by_chip: Dict[str, str], log=print):
        self.state = state
        self.pets = dict(pets_by_chip)
        self.log = log
        self.sessions: Dict[str, Session] = {
            h: Session(d) for h, d in state.setdefault("flapframes", {}).items()
        }
        self.recent: List[bytes] = []

    def _save(self, hdr: str) -> None:
        self.state["flapframes"][hdr] = self.sessions[hdr].to_json()

    # ---- learning -------------------------------------------------------------

    def learn(self, b: bytes) -> bool:
        hdr = b[2:4].hex()
        s = self.sessions.setdefault(hdr, Session())
        L = len(b)
        changed = s.set(4, b[4] ^ (L - 2)) | s.set(5, b[5] ^ 0x84)
        if not s.booted:
            # First data frame of a session: boot message, counter 0, fills the frame.
            changed |= s.set(6, b[6] ^ (L - 8))
            changed |= s.set(7, b[7] ^ 0x0B)
            changed |= s.set(8, b[8] ^ 0x00)
            changed |= s.set(9, b[9] ^ 0x00)
            changed |= s.set(10, b[10] ^ 0x00)
            s.booted = True
            changed = True
        # Length byte of the last message: it ends right before the checksum.
        pos = 6
        while s.known(pos):
            ln = b[pos] ^ s.k[pos]
            nxt = pos + 1 + ln
            if nxt >= L - 1:
                break
            if not s.known(nxt):
                changed |= s.set(nxt, b[nxt] ^ (L - 2 - nxt))
                break
            pos = nxt
        # Chip key bytes in movement messages. An empty chip field is all zeros,
        # so its ciphertext equals the key and repeats; a chip read differs.
        for start, msg_len in self._messages(s, b):
            if msg_len < 25 or not s.known(start) or (b[start] ^ s.k[start]) != 0x13:
                continue
            tag = list(range(start + 18, start + 25))
            if s.known(*tag):
                continue
            seen = s.tags.setdefault(str(start), {})
            ct = b[tag[0]:tag[-1] + 1].hex()
            seen[ct] = seen.get(ct, 0) + 1
            changed = True
            key = self._tag_key(seen)
            if key is not None:
                for p, v in zip(tag, key):
                    s.set(p, v)
                self.log(f"flapframes: learned chip key bytes {tag[0]}..{tag[-1]} for session {hdr}")
        # Direction key bytes: both plain bytes are 0, 1 or 2 and the pair is a
        # known direction. Once one key pair fits every ciphertext seen, use it.
        for start, msg_len in self._messages(s, b):
            if msg_len < 18 or not s.known(start) or (b[start] ^ s.k[start]) != 0x13:
                continue
            d0, d1 = start + 16, start + 17
            if s.known(d0, d1):
                continue
            dirs = s.dirs.setdefault(str(start), [])
            ct = b[d0:d1 + 1].hex()
            if ct not in dirs:
                dirs.append(ct)
                changed = True
            pair = self._direction_key([bytes.fromhex(c) for c in dirs])
            if pair is not None:
                s.set(d0, pair[0])
                s.set(d1, pair[1])
                self.log(f"flapframes: learned direction key bytes {d0},{d1} for session {hdr}")
        if changed:
            self._save(hdr)
        return changed

    def _tag_key(self, seen: Dict[str, int]) -> Optional[bytes]:
        """Pick the keystream for a chip field from the ciphertexts seen there.

        Candidate: a ciphertext seen at least twice (an empty field). Accept it
        only if every other ciphertext then decodes to an FDX-B chip (type 0x01)
        or, with a known pet chip, to that chip.
        """
        cts = [bytes.fromhex(c) for c in seen]
        known = [chip_to_bytes(c) + bytes([TAG_FDXB]) for c in self.pets]
        for c, n in sorted(seen.items(), key=lambda kv: -kv[1]):
            if n < 2:
                break
            key = bytes.fromhex(c)
            others = [bytes(x ^ y for x, y in zip(o, key)) for o in cts if o != key]
            if others and all(o[6] == TAG_FDXB for o in others):
                return key
        # With known pet chips: a ciphertext XOR a known chip gives a key under
        # which some other ciphertext decodes to an empty (all-zero) field.
        for o in cts:
            for plain in known:
                key = bytes(x ^ y for x, y in zip(o, plain))
                if any(bytes(x ^ y for x, y in zip(p, key)) == bytes(7) for p in cts if p != o):
                    return key
        return None

    @staticmethod
    def _direction_key(cts: List[bytes]) -> Optional[tuple]:
        """Return the single (k16, k17) that maps every ciphertext to a known direction."""
        if len(cts) < 3:
            return None
        fits = [(k0, k1) for k0 in range(256) for k1 in range(256)
                if all((((c[0] ^ k0) << 8) | (c[1] ^ k1)) in DIRECTIONS for c in cts)]
        return fits[0] if len(fits) == 1 else None

    def _messages(self, s: Session, b: bytes):
        """Yield (start, length) of each message whose length byte is known."""
        pos, L = 6, len(b)
        while s.known(pos):
            ln = b[pos] ^ s.k[pos]
            start = pos + 1
            if ln == 0 or start + ln > L - 1:
                return
            yield start, ln
            pos = start + ln
            if pos >= L - 1:
                return

    # ---- decoding ------------------------------------------------------------

    def decode(self, b: bytes) -> List[dict]:
        hdr = b[2:4].hex()
        s = self.sessions.get(hdr)
        if not s or not s.known(4) or b[4] ^ s.k[4] != len(b) - 2:
            return []
        out = []
        for start, ln in self._messages(s, b):
            m = {"session": hdr, "start": start, "len": ln}
            t = s.plain(b, start)
            m["type"] = t
            m["name"] = MSG_NAMES.get(t, f"0x{t:02x}") if t is not None else "?"
            if s.known(start + 2, start + 3):
                m["counter"] = (b[start + 2] ^ s.k[start + 2]) | ((b[start + 3] ^ s.k[start + 3]) << 8)
            if t == 0x13 and ln >= 25:
                tag = range(start + 18, start + 25)
                if s.known(*tag):
                    tb = bytes(b[p] ^ s.k[p] for p in tag)
                    if tb[6] == TAG_FDXB:
                        chip = bytes_to_chip(tb)
                        m["chip"] = chip
                        m["pet"] = self.pets.get(chip, "unknown chip")
                    elif tb[6] in TAG_EMPTY:
                        m["pet"] = "none"
                    else:
                        m["tag_raw"] = tb.hex()
                if s.known(start + 16, start + 17):
                    d = ((b[start + 16] ^ s.k[start + 16]) << 8) | (b[start + 17] ^ s.k[start + 17])
                    m["direction"] = DIRECTIONS.get(d, f"0x{d:04x}")
                else:
                    m["direction_cipher"] = b[start + 16:start + 18].hex()
            if t == 0x0C and ln >= 12 and s.known(*range(start + 8, start + 12)):
                mv = int.from_bytes(bytes(b[p] ^ s.k[p] for p in range(start + 8, start + 12)), "little", signed=True)
                m["battery_v"] = mv / 1000
            if t == 0x0D and ln >= 30 and s.known(start + 29):
                m["lockstate_raw"] = b[start + 29] ^ s.k[start + 29]
            out.append(m)
        return out

    def handle(self, b: bytes) -> List[dict]:
        """Learn from and decode one data frame; ignore exact repeats.

        The hub logs every frame twice and the flap retransmits unacknowledged
        frames, so the same bytes can arrive several times.
        """
        if b in self.recent:
            return []
        self.recent.append(b)
        if len(self.recent) > 32:
            self.recent.pop(0)
        self.state["flapframes_active"] = b[2:4].hex()
        self.learn(b)
        return self.decode(b)


def describe(m: dict) -> str:
    parts = [f"{m['name']}"]
    if "counter" in m:
        parts.append(f"#{m['counter']}")
    for key in ("pet", "chip", "direction", "direction_cipher", "battery_v", "lockstate_raw", "tag_raw"):
        if key in m:
            parts.append(f"{key}={m[key]}")
    return " ".join(parts)


if __name__ == "__main__":
    # Replay a bridge log: python flapframes.py bridge.log [config.json]
    import json
    import re
    import sys

    pets = {}
    if len(sys.argv) > 2:
        pets = json.load(open(sys.argv[2])).get("pets_by_chip", {})
    dec = FlapDecoder({}, pets)
    for line in open(sys.argv[1], encoding="utf-8", errors="replace"):
        mm = re.match(r"(\d\d:\d\d:\d\d) HUB .* data (01[0-9a-f]+)$", line.strip())
        if not mm:
            continue
        for msg in dec.handle(bytes.fromhex(mm.group(2))):
            print(mm.group(1), msg["session"], describe(msg))
