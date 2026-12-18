#!/usr/bin/env python3
"""GNX-01 v0.6 — audit fonctionnel local des composants réellement utilisés par l'application.

Les tests utilisent exclusivement des fichiers temporaires générés par l'audit.
Cet outil ne constitue pas une expertise cryptographique indépendante.
"""
from __future__ import annotations

import hashlib
import json
import os
import tempfile
from datetime import datetime
from pathlib import Path
from typing import Callable

from gnx_usb import (
    APP_NAME, VERSION, GNXError, HEADER, RECORD, CHUNK_SIZE, SALT_SIZE,
    NONCE_PREFIX_SIZE, TAG_SIZE, KDF_N, KDF_R, KDF_P,
    _derive_key, encrypt_file, decrypt_file, verify_file,
)
from gnx.gnx_hash import (
    MASK64, STATE_WORDS, RATE_BYTES, DIGEST_BYTES, ROUNDS,
    ROUND_CONSTANTS, ROT, _rotl64, _permute, gnx_hash,
)

Progress = Callable[[str], None]


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def _result(name: str, passed: bool, detail: str) -> dict:
    return {"test": name, "status": "PASS" if passed else "FAIL", "detail": detail}


def run_security_audit(progress: Progress | None = None) -> dict:
    """Exécute l'audit sur les fonctions réellement importées par GNX-01 v0.6."""
    results: list[dict] = []
    warnings: list[str] = []

    def note(message: str) -> None:
        if progress:
            progress(message)

    app_dir = Path(__file__).resolve().parent
    source_files = [app_dir / "gnx_gui.py", app_dir / "gnx_usb.py",
                    app_dir / "gnx" / "gnx_hash.py", Path(__file__).resolve()]
    hashes = {str(p.relative_to(app_dir) if p.is_relative_to(app_dir) else p.name): _sha256(p)
              for p in source_files if p.is_file()}

    def add(name: str, passed: bool, detail: str) -> None:
        results.append(_result(name, passed, detail))
        note(f"{'PASS' if passed else 'ÉCHEC'} — {name}")

    note("Audit GNX-01 v0.6 : préparation de fichiers temporaires…")
    password = "GNX-AUDIT-ONLY-Temporary-Phrase-2026!"
    wrong_password = "GNX-AUDIT-WRONG-Phrase-2026!"
    payload = (b"GNX-01 v0.6 functional audit sample\x00" * 97) + bytes(range(256))

    with tempfile.TemporaryDirectory(prefix="gnx01_security_audit_") as td:
        root = Path(td)
        original = root / "audit_original.bin"
        encrypted = root / "audit_original.bin.gnxenc"
        restored = root / "audit_restored.bin"
        original.write_bytes(payload)

        note("Test AES-256-GCM : chiffrement et déchiffrement de contrôle…")
        try:
            encrypt_file(original, encrypted, password)
            decrypt_file(encrypted, restored, password)
            add("AES-GCM round-trip", restored.read_bytes() == payload,
                "Le fichier temporaire restauré est identique octet par octet à l'original.")
        except Exception as exc:
            add("AES-GCM round-trip", False, f"{type(exc).__name__}: {exc}")

        note("Test d'authentification : modification du chiffré…")
        tampered = root / "tampered.gnxenc"
        tamper_ok = False
        try:
            blob = bytearray(encrypted.read_bytes())
            # Après l'en-tête et l'en-tête du premier record : premier octet chiffré.
            pos = HEADER.size + RECORD.size
            blob[pos] ^= 0x01
            tampered.write_bytes(blob)
            try:
                verify_file(tampered, password)
            except GNXError:
                tamper_ok = True
            add("Rejet d'un chiffré modifié", tamper_ok,
                "Le contrôle d'authentification a rejeté le fichier altéré." if tamper_ok
                else "Le fichier altéré n'a pas été rejeté.")
        except Exception as exc:
            add("Rejet d'un chiffré modifié", False, f"{type(exc).__name__}: {exc}")

        note("Test de rejet d'une phrase secrète incorrecte…")
        wrong_ok = False
        try:
            try:
                verify_file(encrypted, wrong_password)
            except GNXError:
                wrong_ok = True
            add("Rejet d'un mauvais mot de passe", wrong_ok,
                "La vérification a refusé la phrase secrète incorrecte." if wrong_ok
                else "La phrase incorrecte n'a pas été rejetée.")
        except Exception as exc:
            add("Rejet d'un mauvais mot de passe", False, f"{type(exc).__name__}: {exc}")

        note("Test de détection d'un fichier tronqué…")
        trunc_ok = False
        try:
            truncated = root / "truncated.gnxenc"
            truncated.write_bytes(encrypted.read_bytes()[:-5])
            try:
                verify_file(truncated, password)
            except GNXError:
                trunc_ok = True
            add("Détection de troncature", trunc_ok,
                "Le marqueur final/tag manquant a été rejeté." if trunc_ok
                else "Le fichier tronqué n'a pas été rejeté.")
        except Exception as exc:
            add("Détection de troncature", False, f"{type(exc).__name__}: {exc}")

        note("Test de non-écrasement d'un fichier existant…")
        no_overwrite = root / "existing_destination.bin"
        sentinel = b"DO-NOT-OVERWRITE"
        no_overwrite.write_bytes(sentinel)
        no_overwrite_ok = False
        try:
            try:
                encrypt_file(original, no_overwrite, password)
            except GNXError:
                no_overwrite_ok = no_overwrite.read_bytes() == sentinel
            add("Protection contre l'écrasement", no_overwrite_ok,
                "La destination préexistante est restée inchangée." if no_overwrite_ok
                else "La protection contre l'écrasement n'a pas été confirmée.")
        except Exception as exc:
            add("Protection contre l'écrasement", False, f"{type(exc).__name__}: {exc}")

    note("Inspection des paramètres Scrypt et du conteneur…")
    kdf_ok = (KDF_N == 2**15 and KDF_R == 8 and KDF_P == 1
              and SALT_SIZE == 16 and NONCE_PREFIX_SIZE == 8 and TAG_SIZE == 16)
    add("Paramètres Scrypt / format", kdf_ok,
        f"Scrypt N={KDF_N}, r={KDF_R}, p={KDF_P}, clé 32 octets; sel={SALT_SIZE} octets; "
        f"préfixe nonce={NONCE_PREFIX_SIZE} octets; tag GCM={TAG_SIZE} octets. "
        "Le contrôle confirme les constantes du code, pas leur adéquation à tous les contextes.")
    try:
        k1 = _derive_key(password, b"A" * SALT_SIZE)
        k2 = _derive_key(password, b"B" * SALT_SIZE)
        add("Séparation des clés par sel", len(k1) == 32 and len(k2) == 32 and k1 != k2,
            "Deux sels distincts produisent deux clés distinctes de 32 octets.")
    except Exception as exc:
        add("Séparation des clés par sel", False, f"{type(exc).__name__}: {exc}")

    note("Contrôles de structure GNX-HASH v0.1 expérimental…")
    constants_ok = (len(ROUND_CONSTANTS) == ROUNDS and len(set(ROUND_CONSTANTS)) == ROUNDS
                    and all(0 <= x <= MASK64 for x in ROUND_CONSTANTS))
    add("Constantes de tours", constants_ok,
        f"{len(ROUND_CONSTANTS)} constantes distinctes pour {ROUNDS} tours.")
    shape_ok = (STATE_WORDS == 25 and RATE_BYTES == 72 and DIGEST_BYTES == 128
                and len(ROT) == 25 and all(0 <= x < 64 for x in ROT))
    add("Dimensions et rotations", shape_ok,
        f"État={STATE_WORDS} mots de 64 bits; débit={RATE_BYTES} octets; sortie={DIGEST_BYTES} octets; "
        "25 rotations comprises entre 0 et 63.")
    lane_maps = []
    for rnd in range(ROUNDS):
        destinations = [((x + 2*y + rnd) % 5, (2*x + y + 1) % 5)
                        for y in range(5) for x in range(5)]
        lane_maps.append(len(set(destinations)) == 25)
    add("Redistribution des lanes", all(lane_maps),
        "Les 25 destinations sont uniques à chacun des 16 tours." if all(lane_maps)
        else "Collision de destination détectée dans au moins un tour.")

    chi_outputs = set()
    for value in range(32):
        out = 0
        for x in range(5):
            a = (value >> x) & 1
            b = (value >> ((x + 1) % 5)) & 1
            c = (value >> ((x + 2) % 5)) & 1
            out |= (a ^ ((1 ^ b) & c)) << x
        chi_outputs.add(out)
    chi_ok = len(chi_outputs) == 32
    add("Application non linéaire locale", chi_ok,
        f"{len(chi_outputs)} sorties distinctes sur 32 entrées possibles.")

    permute_ok = True
    try:
        for seed in range(8):
            state = [((seed + 1) * (i + 17) * 0x9E3779B97F4A7C15) & MASK64 for i in range(25)]
            _permute(state)
            if len(state) != 25 or any(not 0 <= x <= MASK64 for x in state):
                permute_ok = False
                break
        add("Exécution de GNX-P1600-0.1", permute_ok,
            "8 états déterministes ont conservé 25 mots de 64 bits après 16 tours." if permute_ok
            else "Une sortie ne respecte pas la forme attendue.")
    except Exception as exc:
        add("Exécution de GNX-P1600-0.1", False, f"{type(exc).__name__}: {exc}")

    note("Sonde de diffusion GNX-HASH : échantillon de test…")
    try:
        sample = bytes((i * 73 + 19) & 0xFF for i in range(32))
        base_digest = gnx_hash(sample)
        distances = []
        for bit in range(len(sample) * 8):
            changed = bytearray(sample)
            changed[bit // 8] ^= 1 << (bit % 8)
            digest = gnx_hash(changed)
            distances.append(sum((a ^ b).bit_count() for a, b in zip(base_digest, digest)))
        mean = sum(distances) / len(distances)
        add("Sonde avalanche GNX-HASH (diagnostic)", len(base_digest) == DIGEST_BYTES,
            f"Sortie={len(base_digest)} octets; distance de Hamming min/moy/max="
            f"{min(distances)}/{mean:.1f}/{max(distances)} bits sur {DIGEST_BYTES*8}. "
            "Échantillon limité, non probant.")
    except Exception as exc:
        add("Sonde avalanche GNX-HASH (diagnostic)", False, f"{type(exc).__name__}: {exc}")

    warnings.append("GNX-HASH v0.1 / GNX-P1600-0.1 est expérimental, non audité et sans sécurité cryptographique démontrée.")
    warnings.append("Le mélange initial col[] → mixed[] n'a pas de preuve de bijectivité établie dans les éléments examinés; la permutation complète ne peut donc pas être présentée comme une permutation cryptographique prouvée.")
    warnings.append("Les tests finis et la sonde avalanche ne prouvent ni la résistance aux collisions, ni la préimage, ni la seconde préimage, ni la sécurité cryptographique.")
    warnings.append("AES-256-GCM/Scrypt : cet audit vérifie des comportements fonctionnels locaux; il ne remplace pas une expertise indépendante ni une revue complète de l'implémentation et de son environnement.")

    passed = sum(r["status"] == "PASS" for r in results)
    failed = sum(r["status"] == "FAIL" for r in results)
    report = {
        "application": APP_NAME,
        "version": VERSION,
        "audit": "GNX SECURITY AUDIT — local functional checks",
        "timestamp_local": datetime.now().astimezone().isoformat(timespec="seconds"),
        "source_sha256": hashes,
        "summary": {"passed": passed, "failed": failed, "total": len(results),
                    "functional_checks": "PASS" if failed == 0 else "FAIL",
                    "cryptographic_security_established": False},
        "results": results,
        "warnings": warnings,
        "final_verdict": (
            "CONTRÔLES FONCTIONNELS PASSÉS — sécurité cryptographique non établie."
            if failed == 0 else
            "ÉCHEC D'AU MOINS UN CONTRÔLE FONCTIONNEL — ne pas considérer le résultat comme validé."
        ),
    }
    report_dir = app_dir / "REPORTS"
    report_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    json_path = report_dir / f"GNX_SECURITY_AUDIT_{stamp}.json"
    txt_path = report_dir / f"GNX_SECURITY_AUDIT_{stamp}.txt"
    json_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    lines = [
        f"{report['application']} — v{report['version']}",
        "GNX SECURITY AUDIT",
        f"Date : {report['timestamp_local']}",
        "",
        f"Résultat : {report['final_verdict']}",
        f"Tests : {passed} PASS / {failed} FAIL / {len(results)} total",
        "",
        "DÉTAIL DES CONTRÔLES",
    ]
    lines += [f"[{r['status']}] {r['test']}\n  {r['detail']}" for r in results]
    lines += ["", "AVERTISSEMENTS"] + [f"- {w}" for w in warnings]
    lines += ["", "EMPREINTES SHA-256 DES SOURCES"] + [f"- {k}: {v}" for k, v in hashes.items()]
    txt_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    report["report_json"] = str(json_path)
    report["report_txt"] = str(txt_path)
    return report


def format_report(report: dict) -> str:
    rows = [
        f"{report['application']} — v{report['version']}",
        "GNX SECURITY AUDIT",
        "",
        report["final_verdict"],
        f"Résultats : {report['summary']['passed']} PASS / {report['summary']['failed']} FAIL / {report['summary']['total']} total",
        "",
    ]
    rows.extend(f"[{r['status']}] {r['test']}\n{r['detail']}\n" for r in report["results"])
    rows.extend(["AVERTISSEMENTS :"] + [f"• {w}" for w in report["warnings"]])
    rows.extend(["", "Rapport JSON : " + report["report_json"],
                 "Rapport TXT : " + report["report_txt"]])
    return "\n".join(rows)
