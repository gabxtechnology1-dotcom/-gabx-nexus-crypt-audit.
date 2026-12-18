from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path

from gnx.gnx_hash import gnx_hash


@dataclass
class GNXBlock:
    index: int
    timestamp: str
    event_type: str
    file_name: str
    file_gnx_hash: str
    operator: str
    previous_hash: str
    block_hash: str


class GNXIntegrityLedger:
    """Registre blockchain local chaîné par gnx_hash pour prouver l'intégrité et l'horodatage."""

    def __init__(self, ledger_path: str | Path = "gnx_ledger_chain.json") -> None:
        self.path = Path(ledger_path)
        self.chain: list[GNXBlock] = []
        if self.path.exists():
            self._load()
        else:
            self._create_genesis()

    @staticmethod
    def _compute_block_hash(index: int, timestamp: str, event_type: str, file_name: str, file_gnx_hash: str, operator: str, previous_hash: str) -> str:
        payload = f"{index}|{timestamp}|{event_type}|{file_name}|{file_gnx_hash}|{operator}|{previous_hash}".encode("utf-8")
        return gnx_hash(payload).hex()

    def _create_genesis(self) -> None:
        ts = datetime.now(timezone.utc).isoformat()
        genesis_hash = self._compute_block_hash(0, ts, "GENESIS", "GNX-01-ROOT", "0" * 64, "GABX-SYSTEM", "0" * 64)
        self.chain = [
            GNXBlock(
                index=0,
                timestamp=ts,
                event_type="GENESIS",
                file_name="GNX-01-ROOT",
                file_gnx_hash="0" * 64,
                operator="GABX-SYSTEM",
                previous_hash="0" * 64,
                block_hash=genesis_hash,
            )
        ]
        self._save()

    def _save(self) -> None:
        self.path.write_text(json.dumps([asdict(b) for b in self.chain], indent=2, ensure_ascii=False), encoding="utf-8")

    def _load(self) -> None:
        raw = json.loads(self.path.read_text(encoding="utf-8"))
        self.chain = [GNXBlock(**item) for item in raw]

    def record_file_proof(self, file_path: str | Path, event_type: str = "ENCRYPT_SEAL", operator: str = "GABX-ADMIN") -> GNXBlock:
        """Calcule l'empreinte souveraine gnx_hash d'un fichier et l'ancre dans un nouveau bloc."""
        p = Path(file_path)
        if not p.exists():
            raise FileNotFoundError(f"Fichier introuvable : {p}")

        digest = gnx_hash(p.read_bytes()).hex()
        prev = self.chain[-1]
        idx = prev.index + 1
        ts = datetime.now(timezone.utc).isoformat()
        b_hash = self._compute_block_hash(idx, ts, event_type, p.name, digest, operator, prev.block_hash)

        block = GNXBlock(
            index=idx,
            timestamp=ts,
            event_type=event_type,
            file_name=p.name,
            file_gnx_hash=digest,
            operator=operator,
            previous_hash=prev.block_hash,
            block_hash=b_hash,
        )
        self.chain.append(block)
        self._save()
        return block

    def verify_chain(self) -> tuple[bool, str]:
        """Vérifie l'intégrité cryptographique complète de toute la chaîne de blocs."""
        if not self.chain:
            return False, "Chaîne vide."

        for i, blk in enumerate(self.chain):
            recomputed = self._compute_block_hash(
                blk.index, blk.timestamp, blk.event_type, blk.file_name, blk.file_gnx_hash, blk.operator, blk.previous_hash
            )
            if blk.block_hash != recomputed:
                return False, f"Bloc #{blk.index} corrompu : empreinte invalide."
            if i > 0 and blk.previous_hash != self.chain[i - 1].block_hash:
                return False, f"Rupture de chaînage entre le bloc #{i - 1} et #{blk.index}."

        return True, f"Chaîne valide et intègre ({len(self.chain)} blocs vérifiés via gnx_hash)."
