#!/usr/bin/env python3
"""GABX NEXUS-CRYPT GNX-01 v0.6 — moteur cryptographique portable USB.

Prototype de chiffrement de fichiers par AES-256-GCM et dérivation Scrypt.
GNX-HASH reste expérimental et n'est jamais utilisé pour protéger les fichiers.
"""
from __future__ import annotations

import argparse
import getpass
import os
import struct
import sys
import tempfile
from pathlib import Path
from typing import BinaryIO, Callable

try:
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
except ImportError:  # pragma: no cover - message shown to the operator
    print("Dépendance absente. Exécutez install_windows.bat ou install_linux.sh.", file=sys.stderr)
    raise

from gnx.gnx_hash import gnx_hash

APP_NAME = "GABX NEXUS-CRYPT GNX-01"
VERSION = "0.7.0"
MAGIC = b"GNXUSB01"
HEADER = struct.Struct(">8s16s8sI")  # magic, salt, nonce prefix, chunk size
RECORD = struct.Struct(">IB")       # ciphertext length, flags
CHUNK_SIZE = 1024 * 1024             # 1 MiB
SALT_SIZE = 16
NONCE_PREFIX_SIZE = 8
TAG_SIZE = 16
KDF_N = 1 << 15
KDF_R = 8
KDF_P = 1
MAX_GNX_HASH_FILE = 64 * 1024 * 1024
FLAG_DATA = 0
FLAG_FINAL = 1


class GNXError(Exception):
    """Erreur contrôlée de l'application GNX."""


def _derive_key(password: str, salt: bytes) -> bytes:
    if not isinstance(password, str) or not password:
        raise GNXError("Le mot de passe ne peut pas être vide.")
    try:
        password_bytes = password.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise GNXError("Le mot de passe contient des caractères non valides.") from exc
    kdf = Scrypt(salt=salt, length=32, n=KDF_N, r=KDF_R, p=KDF_P)
    return kdf.derive(password_bytes)


def _nonce(prefix: bytes, counter: int) -> bytes:
    if counter > 0xFFFFFFFF:
        raise GNXError("Fichier trop volumineux pour le format GNXUSB01.")
    return prefix + counter.to_bytes(4, "big")


def _aad(header: bytes, counter: int, flag: int) -> bytes:
    return header + counter.to_bytes(4, "big") + bytes((flag,))


def _safe_paths(source: Path, destination: Path | None = None) -> Path:
    try:
        src = source.expanduser().resolve(strict=True)
    except FileNotFoundError as exc:
        raise GNXError(f"Fichier introuvable : {source}") from exc
    if not src.is_file():
        raise GNXError("La source doit être un fichier ordinaire.")
    if destination is not None:
        dst = destination.expanduser().resolve(strict=False)
        if src == dst:
            raise GNXError("La source et la destination ne peuvent pas être identiques.")
        if dst.exists():
            raise GNXError(f"La destination existe déjà : {dst}. Aucun écrasement automatique.")
        if not dst.parent.exists() or not dst.parent.is_dir():
            raise GNXError(f"Le dossier de destination n'existe pas : {dst.parent}")
    return src


def _temporary_path(destination: Path) -> Path:
    fd, name = tempfile.mkstemp(prefix=f".{destination.name}.", suffix=".tmp", dir=str(destination.parent))
    os.close(fd)
    return Path(name)


def _commit_temp(temp_path: Path, destination: Path) -> None:
    # Recheck before commit to avoid knowingly replacing a file created meanwhile.
    if destination.exists():
        raise GNXError(f"La destination est apparue pendant l'opération : {destination}")
    os.replace(temp_path, destination)


def encrypt_file(source: Path | str, destination: Path | str, password: str,
                 progress_callback: Callable[[int, int], None] | None = None) -> Path:
    """Chiffre en flux par blocs AES-256-GCM, sans charger tout le fichier en RAM."""
    src = _safe_paths(Path(source), Path(destination))
    dst = Path(destination).expanduser().resolve(strict=False)
    if len(password) < 12:
        raise GNXError("Choisissez une phrase secrète d'au moins 12 caractères (16 ou plus recommandé).")

    salt = os.urandom(SALT_SIZE)
    nonce_prefix = os.urandom(NONCE_PREFIX_SIZE)
    header = HEADER.pack(MAGIC, salt, nonce_prefix, CHUNK_SIZE)
    key = _derive_key(password, salt)
    cipher = AESGCM(key)
    tmp = _temporary_path(dst)
    counter = 0

    try:
        with src.open("rb") as fin, tmp.open("wb") as fout:
            fout.write(header)
            total_size = src.stat().st_size
            processed = 0
            while True:
                block = fin.read(CHUNK_SIZE)
                if not block:
                    break
                encrypted = cipher.encrypt(_nonce(nonce_prefix, counter), block,
                                           _aad(header, counter, FLAG_DATA))
                fout.write(RECORD.pack(len(encrypted), FLAG_DATA))
                fout.write(encrypted)
                counter += 1
                processed += len(block)
                if progress_callback is not None:
                    progress_callback(processed, total_size)
            # Authenticated end marker makes truncation detectable, even on empty files.
            final = cipher.encrypt(_nonce(nonce_prefix, counter), b"",
                                   _aad(header, counter, FLAG_FINAL))
            fout.write(RECORD.pack(len(final), FLAG_FINAL))
            fout.write(final)
            if progress_callback is not None and total_size == 0:
                progress_callback(0, 0)
            fout.flush()
            os.fsync(fout.fileno())
        _commit_temp(tmp, dst)
        return dst
    except Exception:
        tmp.unlink(missing_ok=True)
        raise


def _read_exact(stream: BinaryIO, size: int) -> bytes:
    chunks = bytearray()
    while len(chunks) < size:
        part = stream.read(size - len(chunks))
        if not part:
            raise GNXError("Fichier chiffré incomplet ou endommagé.")
        chunks.extend(part)
    return bytes(chunks)


def _decrypt_stream(source: Path, password: str, output: BinaryIO | None,
                    progress_callback: Callable[[int, int], None] | None = None) -> int:
    container_size = source.stat().st_size
    with source.open("rb") as fin:
        header = _read_exact(fin, HEADER.size)
        magic, salt, nonce_prefix, chunk_size = HEADER.unpack(header)
        if magic != MAGIC:
            raise GNXError("Ce fichier n'est pas un conteneur GNXUSB01 reconnu.")
        if chunk_size != CHUNK_SIZE:
            raise GNXError("Taille de bloc non prise en charge par cette version.")
        cipher = AESGCM(_derive_key(password, salt))
        counter = 0
        total = 0
        final_seen = False

        while not final_seen:
            raw_record = fin.read(RECORD.size)
            if not raw_record:
                raise GNXError("Marqueur final absent : fichier tronqué.")
            if len(raw_record) != RECORD.size:
                raise GNXError("Enregistrement incomplet dans le fichier chiffré.")
            encrypted_len, flag = RECORD.unpack(raw_record)
            if flag not in (FLAG_DATA, FLAG_FINAL):
                raise GNXError("Indicateur d'enregistrement invalide.")
            if encrypted_len < TAG_SIZE or encrypted_len > CHUNK_SIZE + TAG_SIZE:
                raise GNXError("Longueur d'enregistrement invalide.")
            encrypted = _read_exact(fin, encrypted_len)
            try:
                plain = cipher.decrypt(_nonce(nonce_prefix, counter), encrypted,
                                       _aad(header, counter, flag))
            except InvalidTag as exc:
                raise GNXError("Authentification refusée : mot de passe incorrect ou fichier modifié.") from exc

            if flag == FLAG_FINAL:
                if plain or encrypted_len != TAG_SIZE:
                    raise GNXError("Marqueur final invalide.")
                final_seen = True
                if fin.read(1):
                    raise GNXError("Données supplémentaires après le marqueur final.")
            else:
                if not plain or len(plain) > CHUNK_SIZE:
                    raise GNXError("Bloc de données invalide.")
                if output is not None:
                    output.write(plain)
                total += len(plain)
            counter += 1
            if progress_callback is not None:
                progress_callback(fin.tell(), container_size)
        return total


def decrypt_file(source: Path | str, destination: Path | str, password: str,
                 progress_callback: Callable[[int, int], None] | None = None) -> Path:
    src = _safe_paths(Path(source), Path(destination))
    dst = Path(destination).expanduser().resolve(strict=False)
    tmp = _temporary_path(dst)
    try:
        with tmp.open("wb") as fout:
            _decrypt_stream(src, password, fout, progress_callback)
            fout.flush()
            os.fsync(fout.fileno())
        _commit_temp(tmp, dst)
        return dst
    except Exception:
        tmp.unlink(missing_ok=True)
        raise


def verify_file(source: Path | str, password: str,
                progress_callback: Callable[[int, int], None] | None = None) -> int:
    """Vérifie les tags GCM de tous les blocs sans créer de fichier déchiffré."""
    src = _safe_paths(Path(source))
    return _decrypt_stream(src, password, None, progress_callback)


def hash_file_experimental(source: Path | str) -> str:
    src = _safe_paths(Path(source))
    size = src.stat().st_size
    if size > MAX_GNX_HASH_FILE:
        raise GNXError(f"GNX-HASH v0.1 est limité à {MAX_GNX_HASH_FILE // (1024 * 1024)} MiB par fichier dans cette version.")
    return gnx_hash(src.read_bytes()).hex()


def default_encrypted_path(source: Path) -> Path:
    return Path(str(source) + ".gnxenc")


def default_decrypted_path(source: Path) -> Path:
    if source.name.lower().endswith(".gnxenc"):
        return source.with_name(source.name[:-7])
    return source.with_name(source.name + ".decrypted")


def _password_for_encrypt() -> str:
    first = getpass.getpass("Phrase secrète (12 caractères minimum, 16+ recommandé) : ")
    second = getpass.getpass("Confirmer la phrase secrète : ")
    if first != second:
        raise GNXError("Les deux phrases secrètes ne correspondent pas.")
    return first


def _password_for_unlock() -> str:
    value = getpass.getpass("Phrase secrète : ")
    if not value:
        raise GNXError("La phrase secrète ne peut pas être vide.")
    return value


def _run_menu() -> int:
    print(f"\n{APP_NAME} — logiciel USB v{VERSION}")
    print("=" * 48)
    print("1. Chiffrer un fichier")
    print("2. Déchiffrer un fichier")
    print("3. Vérifier l'intégrité d'un fichier chiffré")
    print("4. Calculer GNX-HASH 1024 bits (expérimental)")
    print("5. Informations sur le support de stockage")
    print("0. Quitter")
    choice = input("\nVotre choix : ").strip()
    try:
        if choice == "1":
            src = Path(input("Chemin du fichier à chiffrer : ").strip().strip('"'))
            dst = default_encrypted_path(src)
            out = encrypt_file(src, dst, _password_for_encrypt())
            print(f"\nFichier chiffré : {out}")
        elif choice == "2":
            src = Path(input("Chemin du fichier .gnxenc : ").strip().strip('"'))
            dst = default_decrypted_path(src)
            out = decrypt_file(src, dst, _password_for_unlock())
            print(f"\nFichier déchiffré : {out}")
        elif choice == "3":
            src = Path(input("Chemin du fichier .gnxenc : ").strip().strip('"'))
            size = verify_file(src, _password_for_unlock())
            print(f"\nINTÉGRITÉ VALIDÉE — {size} octet(s) authentifié(s).")
        elif choice == "4":
            src = Path(input("Chemin du fichier à analyser : ").strip().strip('"'))
            print("\nGNX-HASH 1024 bits (expérimental) :")
            print(hash_file_experimental(src))
        elif choice == "5":
            here = Path(__file__).resolve().parent
            usage = os.statvfs(here) if hasattr(os, "statvfs") else None
            print(f"\nDossier de l'application : {here}")
            try:
                import shutil
                total, used, free = shutil.disk_usage(here)
                print(f"Espace total : {total / (1024**3):.2f} GiB")
                print(f"Espace libre : {free / (1024**3):.2f} GiB")
            except OSError as exc:
                print(f"Espace disque non disponible : {exc}")
        elif choice == "0":
            return 0
        else:
            print("Choix non reconnu.")
            return 2
    except (GNXError, OSError, ValueError) as exc:
        print(f"\nERREUR : {exc}", file=sys.stderr)
        return 1
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=f"{APP_NAME} v{VERSION} — logiciel USB")
    sub = parser.add_subparsers(dest="command")
    enc = sub.add_parser("encrypt", help="Chiffrer un fichier")
    enc.add_argument("source", type=Path)
    enc.add_argument("--output", type=Path)
    dec = sub.add_parser("decrypt", help="Déchiffrer un fichier")
    dec.add_argument("source", type=Path)
    dec.add_argument("--output", type=Path)
    ver = sub.add_parser("verify", help="Vérifier l'authenticité et l'intégrité")
    ver.add_argument("source", type=Path)
    hsh = sub.add_parser("hash", help="Calculer GNX-HASH expérimental")
    hsh.add_argument("source", type=Path)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command is None:
        return _run_menu()
    try:
        if args.command == "encrypt":
            password = _password_for_encrypt()
            destination = args.output or default_encrypted_path(args.source)
            print(f"Fichier chiffré : {encrypt_file(args.source, destination, password)}")
        elif args.command == "decrypt":
            password = _password_for_unlock()
            destination = args.output or default_decrypted_path(args.source)
            print(f"Fichier déchiffré : {decrypt_file(args.source, destination, password)}")
        elif args.command == "verify":
            size = verify_file(args.source, _password_for_unlock())
            print(f"INTÉGRITÉ VALIDÉE — {size} octet(s) authentifié(s).")
        elif args.command == "hash":
            print("GNX-HASH v0.1 — 1024 bits, expérimental et non audité")
            print(hash_file_experimental(args.source))
        return 0
    except (GNXError, OSError, ValueError) as exc:
        print(f"ERREUR : {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
