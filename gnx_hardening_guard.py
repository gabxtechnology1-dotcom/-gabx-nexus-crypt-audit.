from __future__ import annotations
import ctypes, os
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

_SEEN_NONCES: set[bytes] = set()

def validate_x25519_public_key(raw_pub: bytes) -> X25519PublicKey:
    """Valide la longueur (32 octets) et rejette les points d'ordre faible (tout-zéro)."""
    if not isinstance(raw_pub, (bytes, bytearray)) or len(raw_pub) != 32:
        raise ValueError("Invalid X25519 public key length (must be 32 bytes).")
    if bytes(raw_pub) == b"\x00" * 32:
        raise ValueError("Rejected low-order all-zero X25519 public key.")
    return X25519PublicKey.from_public_bytes(bytes(raw_pub))

def secure_wipe_bytearray(buf: bytearray) -> None:
    """Écrase physiquement un bytearray sensible en mémoire vive."""
    if isinstance(buf, bytearray) and len(buf) > 0:
        addr = ctypes.addressof(ctypes.c_char.from_buffer(buf))
        ctypes.memset(addr, 0xFF, len(buf))
        ctypes.memset(addr, 0x00, len(buf))

def install_crypto_hygiene_guard() -> None:
    """Empêche toute réutilisation de nonce AES-GCM et bloque les clés X25519 faibles."""
    orig_enc = getattr(AESGCM, "_gnx_orig_enc", AESGCM.encrypt)
    AESGCM._gnx_orig_enc = orig_enc

    def guarded_encrypt(self, nonce, data, associated_data):
        nb = bytes(nonce)
        if len(nb) < 12 or nb == b"\x00" * len(nb):
            raise ValueError("Rejected weak or all-zero AEAD nonce.")
        if nb in _SEEN_NONCES:
            raise RuntimeError("CRITICAL SECURITY GUARD: Duplicate AES-GCM nonce blocked!")
        _SEEN_NONCES.add(nb)
        return orig_enc(self, nonce, data, associated_data)

    AESGCM.encrypt = guarded_encrypt

    orig_xpub = getattr(X25519PublicKey, "_gnx_orig_from_pub", X25519PublicKey.from_public_bytes)
    X25519PublicKey._gnx_orig_from_pub = orig_xpub

    @classmethod
    def guarded_from_pub(cls, data):
        if len(data) != 32 or bytes(data) == b"\x00" * 32:
            raise ValueError("Rejected invalid or low-order X25519 public key.")
        return orig_xpub(data)

    X25519PublicKey.from_public_bytes = guarded_from_pub
