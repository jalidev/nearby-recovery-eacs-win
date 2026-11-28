"""Apple CoreUtils CUPairingSession transient Pair-Setup & CUPairingStream."""

from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from srptools import SRPClientSession, SRPContext, SRPException, constants

from .tlv8 import PairingError, PairingFlags, PairingMethod, PairingState, TlvType, decode_tlv, encode_tlv


class PairSetupError(RuntimeError):
    """Raised when SRP-6a Pair-Setup fails, errors, or receives unexpected state."""


@dataclass(frozen=True)
class M2Challenge:
    """Server Pair-Setup M2 SRP challenge."""

    salt: bytes
    server_public_key: bytes
    flags: int = 0


def _encode_flags_bytes(flags: int) -> bytes:
    if flags == 0:
        return b"\x00"
    length = (flags.bit_length() + 7) // 8
    return flags.to_bytes(length, "little")


def _check_tlv_error(tlv: dict[int, bytes], context_label: str) -> None:
    if TlvType.ERROR not in tlv:
        return
    code = int.from_bytes(tlv[TlvType.ERROR], "little")
    try:
        err_name = PairingError(code).name
    except ValueError:
        err_name = f"0x{code:02x}"
    retry = ""
    if TlvType.RETRY_DELAY in tlv:
        delay = int.from_bytes(tlv[TlvType.RETRY_DELAY], "little")
        retry = f", retry_delay={delay}s"
    raise PairSetupError(f"Peer returned pairing error during {context_label}: {err_name}{retry}")


def validate_six_digit_pin(pin: str) -> str:
    """Validate Apple 6-digit numeric pairing code format."""
    if not isinstance(pin, str) or len(pin) != 6 or not (pin.isascii() and pin.isdigit()):
        raise ValueError("Pairing code must be exactly 6 ASCII digits")
    return pin


class TransientPairSetupClient:
    """Client state machine for transient SRP-6a Pair-Setup (M1 -> M4).

    Matches Apple ``SKConnection`` transient pairing (``kPairingFlag_Transient = 0x10``)
    over 3072-bit SRP-6a with SHA-512 (username ``"Pair-Setup"``).
    """

    SRP_USERNAME = "Pair-Setup"

    def __init__(self) -> None:
        self._session: SRPClientSession | None = None
        self._m1_sent: bool = False
        self._m3_sent: bool = False
        self.shared_secret: bytes | None = None

    def build_m1(self, flags: int = PairingFlags.TRANSIENT) -> bytes:
        """Build Pair-Setup M1 TLV8 payload."""
        if self._m1_sent:
            raise PairSetupError("Pair-Setup M1 already built")
        self._m1_sent = True
        tlv: dict[int, bytes] = {
            TlvType.METHOD: bytes([PairingMethod.PAIR_SETUP]),
            TlvType.STATE: bytes([PairingState.M1]),
        }
        if flags:
            tlv[TlvType.FLAGS] = _encode_flags_bytes(flags)
        return encode_tlv(tlv)

    def parse_m2(self, tlv_bytes: bytes) -> M2Challenge:
        """Parse and validate peer M2 challenge (salt + SRP server public key B)."""
        tlv = decode_tlv(tlv_bytes)
        _check_tlv_error(tlv, "M2")
        state = int.from_bytes(tlv.get(TlvType.STATE, b""), "little")
        if state != PairingState.M2:
            raise PairSetupError(f"Expected Pair-Setup M2 (0x02), got state=0x{state:02x}")
        salt = tlv.get(TlvType.SALT)
        server_pub = tlv.get(TlvType.PUBLIC_KEY)
        if not salt or not server_pub:
            raise PairSetupError("Pair-Setup M2 missing SALT or PUBLIC_KEY")
        flags = int.from_bytes(tlv.get(TlvType.FLAGS, b"\x00"), "little")
        return M2Challenge(salt=salt, server_public_key=server_pub, flags=flags)

    def build_m3(self, challenge: M2Challenge, pin: str) -> bytes:
        """Compute SRP-6a client public key (A) and proof (M1) from 6-digit PIN."""
        if self._m3_sent:
            raise PairSetupError("Pair-Setup M3 already built; retries are disabled")
        validate_six_digit_pin(pin)
        context = SRPContext(
            self.SRP_USERNAME,
            pin,
            prime=constants.PRIME_3072,
            generator=constants.PRIME_3072_GEN,
            hash_func=hashlib.sha512,
        )
        try:
            session = SRPClientSession(context, private=os.urandom(32))
            session.process(challenge.server_public_key, challenge.salt)
        except SRPException as exc:
            raise PairSetupError(f"SRP-6a client processing failed: {exc}") from exc
        self._session = session
        self._m3_sent = True
        client_pub = session.public_bin
        client_proof = session.key_proof_bin
        return encode_tlv(
            {
                TlvType.STATE: bytes([PairingState.M3]),
                TlvType.PUBLIC_KEY: client_pub,
                TlvType.PROOF: client_proof,
            }
        )

    def process_m4(self, tlv_bytes: bytes) -> bytes:
        """Verify peer M4 server proof (M2) and return raw SRP shared secret K."""
        if self._session is None:
            raise PairSetupError("Cannot process M4 before M3")
        tlv = decode_tlv(tlv_bytes)
        _check_tlv_error(tlv, "M4")
        state = int.from_bytes(tlv.get(TlvType.STATE, b""), "little")
        if state != PairingState.M4:
            raise PairSetupError(f"Expected Pair-Setup M4 (0x04), got state=0x{state:02x}")
        server_proof = tlv.get(TlvType.PROOF)
        if not server_proof:
            raise PairSetupError("Pair-Setup M4 missing server PROOF")
        if not self._session.verify_proof(server_proof):
            raise PairSetupError("Server SRP proof verification failed in M4")
        self.shared_secret = self._session.key_bin
        return self.shared_secret


def hkdf_sha512_32(ikm: bytes, info: bytes, salt: bytes = b"") -> bytes:
    """Derive a 32-byte key using HKDF-SHA-512 matching Apple CryptoHKDF."""
    return HKDF(
        algorithm=hashes.SHA512(),
        length=32,
        salt=salt,
        info=info,
    ).derive(ikm)


class CUPairingStream:
    """Apple ``CUPairingStream`` ChaCha20-Poly1305 encrypted transport stream.

    Key derivation and 12-byte little-endian nonce incrementing match
    ``CoreUtils.framework/CUPairingStream.m`` and ``CUPairingSession.m``.
    """

    AUTH_TAG_LENGTH = 16
    NONCE_LENGTH = 12

    def __init__(self, encrypt_key: bytes, decrypt_key: bytes, name: str = "main") -> None:
        if len(encrypt_key) != 32 or len(decrypt_key) != 32:
            raise ValueError("CUPairingStream keys must be 32 bytes")
        self.name = name
        self._encrypt_aead = ChaCha20Poly1305(encrypt_key)
        self._decrypt_aead = ChaCha20Poly1305(decrypt_key)
        self._encrypt_nonce = bytearray(self.NONCE_LENGTH)
        self._decrypt_nonce = bytearray(self.NONCE_LENGTH)

    @classmethod
    def from_shared_secret(
        cls,
        shared_secret: bytes,
        stream_name: str = "main",
        *,
        is_client: bool = True,
    ) -> CUPairingStream:
        """Open a named CUPairingStream from raw SRP/pairing shared secret."""
        if not stream_name:
            raise ValueError("Stream name must not be empty")
        if len(shared_secret) < 32:
            raise ValueError("Shared secret too small (expected >= 32 bytes)")
        client_info = f"ClientEncrypt-{stream_name}".encode("utf-8")
        server_info = f"ServerEncrypt-{stream_name}".encode("utf-8")
        client_key = hkdf_sha512_32(shared_secret, info=client_info, salt=b"")
        server_key = hkdf_sha512_32(shared_secret, info=server_info, salt=b"")
        if is_client:
            return cls(encrypt_key=client_key, decrypt_key=server_key, name=stream_name)
        return cls(encrypt_key=server_key, decrypt_key=client_key, name=stream_name)

    @staticmethod
    def _increment_nonce(nonce: bytearray) -> None:
        for i in range(12):
            nonce[i] = (nonce[i] + 1) & 0xFF
            if nonce[i] != 0:
                break

    def encrypt(self, plaintext: bytes, aad: bytes = b"") -> bytes:
        """Encrypt plaintext with AAD and advance the 12-byte little-endian nonce."""
        sealed = self._encrypt_aead.encrypt(bytes(self._encrypt_nonce), plaintext, aad)
        self._increment_nonce(self._encrypt_nonce)
        return sealed

    def decrypt(self, ciphertext_with_tag: bytes, aad: bytes = b"") -> bytes:
        """Decrypt ciphertext+tag with AAD and advance the 12-byte little-endian nonce."""
        if len(ciphertext_with_tag) < self.AUTH_TAG_LENGTH:
            raise PairSetupError("Encrypted payload shorter than 16-byte Poly1305 tag")
        try:
            plaintext = self._decrypt_aead.decrypt(
                bytes(self._decrypt_nonce), ciphertext_with_tag, aad
            )
        except InvalidTag as exc:
            self._increment_nonce(self._decrypt_nonce)
            raise PairSetupError("ChaCha20-Poly1305 authentication tag verification failed") from exc
        self._increment_nonce(self._decrypt_nonce)
        return plaintext
