from __future__ import annotations

import base64
import json
import os
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from gnx.gnx_hash import gnx_hash


@dataclass
class GNXSecureIdentity:
    node_name: str
    private_key_b64: str
    public_key_b64: str
    fingerprint: str


def generate_node_identity(node_name: str) -> GNXSecureIdentity:
    """Génère une paire de clés éphémères X25519 et une empreinte souveraine gnx_hash."""
    priv = X25519PrivateKey.generate()
    pub = priv.public_key()

    priv_bytes = priv.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_bytes = pub.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )

    fp = gnx_hash(pub_bytes).hex()[:24].upper()
    return GNXSecureIdentity(
        node_name=node_name.strip() or "GNX-NODE",
        private_key_b64=base64.b64encode(priv_bytes).decode("ascii"),
        public_key_b64=base64.b64encode(pub_bytes).decode("ascii"),
        fingerprint=fp,
    )


def derive_session_key(my_private_b64: str, peer_public_b64: str, context: bytes = b"GNX-01-COMMS-v1") -> bytes:
    """Dérive une clé de session AES-256 via échange Diffie-Hellman X25519 + HKDF."""
    priv = X25519PrivateKey.from_private_bytes(base64.b64decode(my_private_b64))
    peer_pub = X25519PublicKey.from_public_bytes(base64.b64decode(peer_public_b64))
    shared_secret = priv.exchange(peer_pub)

    # Renforcement hybride avec gnx_hash + HKDF-SHA256
    hybrid_seed = gnx_hash(shared_secret + context)
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=context,
    ).derive(hybrid_seed)


def seal_packet(sender_name: str, my_private_b64: str, peer_public_b64: str, plaintext: str) -> str:
    """Chiffre et authentifie un message destiné à un pair GNX-01 sous forme de paquet JSON."""
    key = derive_session_key(my_private_b64, peer_public_b64)
    nonce = os.urandom(12)
    aad = f"GNX01|{sender_name}".encode("utf-8")
    ct = AESGCM(key).encrypt(nonce, plaintext.encode("utf-8"), aad)

    sender_pub = X25519PrivateKey.from_private_bytes(base64.b64decode(my_private_b64)).public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )

    packet = {
        "protocol": "GNX-COMMS-AEAD-256",
        "sender": sender_name,
        "sender_pub": base64.b64encode(sender_pub).decode("ascii"),
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "ciphertext": base64.b64encode(ct).decode("ascii"),
        "gnx_integrity": gnx_hash(nonce + ct).hex(),
    }
    return json.dumps(packet, ensure_ascii=False, indent=2)


def open_packet(my_private_b64: str, packet_json: str) -> dict:
    """Vérifie l'intégrité gnx_hash et déchiffre un paquet reçu d'un pair GNX-01."""
    pkt = json.loads(packet_json)
    if pkt.get("protocol") != "GNX-COMMS-AEAD-256":
        raise ValueError("Protocole de paquet GNX-01 non reconnu.")

    nonce = base64.b64decode(pkt["nonce"])
    ct = base64.b64decode(pkt["ciphertext"])

    expected_hash = gnx_hash(nonce + ct).hex()
    if expected_hash != pkt.get("gnx_integrity"):
        raise ValueError("Alerte intégrité : l'empreinte gnx_hash du paquet a été altérée.")

    key = derive_session_key(my_private_b64, pkt["sender_pub"])
    aad = f"GNX01|{pkt['sender']}".encode("utf-8")
    plaintext = AESGCM(key).decrypt(nonce, ct, aad).decode("utf-8")

    return {
        "sender": pkt["sender"],
        "timestamp": pkt["timestamp"],
        "plaintext": plaintext,
        "integrity": "VERIFIED (GNX-HASH + AES-GCM-256)",
    }
