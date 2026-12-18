"""
GNX-HASH 0.1 — prototype expérimental GABX.

Construction sponge de recherche :
- état : 1600 bits (25 mots de 64 bits)
- débit : 576 bits (72 octets)
- capacité : 1024 bits
- sortie : 1024 bits (128 octets)

La permutation GNX-P1600-0.1 est une proposition originale de prototype
au niveau du projet, non auditée et sans sécurité cryptographique démontrée.
Ne pas l'utiliser pour la sécurité en production.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable

MASK64 = (1 << 64) - 1
STATE_WORDS = 25
RATE_BYTES = 72
DIGEST_BYTES = 128
ROUNDS = 16

# Constantes fixes de la version 0.1. Elles sont publiques et font partie
# de la spécification de cette version expérimentale.
ROUND_CONSTANTS = (
    0x243F6A8885A308D3, 0x13198A2E03707344,
    0xA4093822299F31D0, 0x082EFA98EC4E6C89,
    0x452821E638D01377, 0xBE5466CF34E90C6C,
    0xC0AC29B7C97C50DD, 0x3F84D5B5B5470917,
    0x9216D5D98979FB1B, 0xD1310BA698DFB5AC,
    0x2FFD72DBD01ADFB7, 0xB8E1AFED6A267E96,
    0xBA7C9045F12C7F99, 0x24A19947B3916CF7,
    0x0801F2E2858EFC16, 0x636920D871574E69,
)

ROT = (
    0, 1, 7, 12, 18,
    23, 4, 9, 15, 21,
    2, 8, 14, 20, 25,
    6, 11, 17, 22, 28,
    10, 16, 19, 24, 30,
)

def _rotl64(x: int, n: int) -> int:
    n %= 64
    if n == 0:
        return x & MASK64
    return ((x << n) | (x >> (64 - n))) & MASK64

def _permute(state: list[int]) -> None:
    """Permutation GNX-P1600-0.1, transformation expérimentale en 16 tours."""
    for rnd, rc in enumerate(ROUND_CONSTANTS):
        # Mélange des colonnes : XOR, addition modulaire et rotation.
        col = [0] * 5
        for x in range(5):
            v = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20]
            col[x] = (v + _rotl64(state[(x + 1) % 25], rnd + x + 1)) & MASK64

        mixed = [0] * 25
        for y in range(5):
            for x in range(5):
                i = x + 5 * y
                neighbor = col[(x + 1) % 5] ^ _rotl64(col[(x + 4) % 5], (rnd * 3 + y + 1) % 64)
                mixed[i] = state[i] ^ neighbor

        # Redistribution non linéaire et rotations par lane.
        moved = [0] * 25
        for y in range(5):
            for x in range(5):
                src = x + 5 * y
                dst_x = (x + 2 * y + rnd) % 5
                dst_y = (2 * x + y + 1) % 5
                dst = dst_x + 5 * dst_y
                a = mixed[src]
                b = mixed[((x + 1) % 5) + 5 * y]
                c = mixed[((x + 2) % 5) + 5 * y]
                nonlinear = a ^ ((~b & MASK64) & c)
                moved[dst] ^= _rotl64(nonlinear, ROT[src] + rnd)

        # Injection de constante et couplage global.
        moved[0] ^= rc
        moved[12] = (moved[12] + _rotl64(moved[0], rnd + 7)) & MASK64
        moved[24] ^= _rotl64(moved[12], rnd + 13)
        state[:] = [v & MASK64 for v in moved]

def _absorb_block(state: list[int], block: bytes) -> None:
    for i in range(RATE_BYTES // 8):
        state[i] ^= int.from_bytes(block[i * 8:(i + 1) * 8], "little")
    _permute(state)

def gnx_hash(data: bytes | bytearray | memoryview) -> bytes:
    """
    Calcule le digest expérimental GNX-HASH 0.1 (128 octets / 1024 bits).

    Accepte uniquement des données bytes-like. Le résultat est déterministe.
    """
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError("data doit être bytes, bytearray ou memoryview")
    message = bytes(data)
    state = [0] * STATE_WORDS

    # Domaine GNX-HASH v0.1 et longueur du message : séparation de domaine.
    prefix = b"GNX-HASH\x00V0.1\x00" + len(message).to_bytes(8, "little")
    payload = prefix + message

    # Padding explicite de type sponge, sans prétention de standardisation.
    payload += b"\x01"
    payload += b"\x00" * ((RATE_BYTES - (len(payload) % RATE_BYTES) - 1) % RATE_BYTES)
    payload += b"\x80"

    for offset in range(0, len(payload), RATE_BYTES):
        _absorb_block(state, payload[offset:offset + RATE_BYTES])

    output = bytearray()
    while len(output) < DIGEST_BYTES:
        for word in state[:RATE_BYTES // 8]:
            output.extend(word.to_bytes(8, "little"))
        if len(output) < DIGEST_BYTES:
            _permute(state)
    return bytes(output[:DIGEST_BYTES])

@dataclass
class GNXHash:
    """Interface pratique incrémentale simplifiée (bufferise jusqu'au digest)."""
    _buffer: bytearray

    def __init__(self) -> None:
        self._buffer = bytearray()

    def update(self, data: bytes) -> "GNXHash":
        if not isinstance(data, (bytes, bytearray, memoryview)):
            raise TypeError("data doit être bytes-like")
        self._buffer.extend(data)
        return self

    def digest(self) -> bytes:
        return gnx_hash(self._buffer)

    def hexdigest(self) -> str:
        return self.digest().hex()

    def copy(self) -> "GNXHash":
        other = GNXHash()
        other._buffer = self._buffer.copy()
        return other
