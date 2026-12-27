import base64
import hashlib
import hmac
import json
import os
from typing import Any, Dict

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


class TieredCryptoEngine:
    """
    Implements sensitivity-tiered cryptographic primitives:
      - Tier 1 (Public): Plaintext
      - Tier 2 (Searchable Restricted): Deterministic HMAC-SHA256 token
      - Tier 3 (High-Confidentiality): Randomized AES-256-GCM (96-bit IV + AAD)
      - Document Integrity: Canonical SHA-256 HMAC tag stored in '_hmac'
    """

    def __init__(self, master_kek: bytes):
        if len(master_kek) < 32:
            raise ValueError("Master Key Encryption Key (KEK) must be at least 32 bytes.")
        self._kek = master_kek
        self._dek_cache: Dict[str, bytes] = {}
        self._integrity_key = self._derive_key("document-integrity-hmac-v1")

    def _derive_key(self, context: str) -> bytes:
        """Derives an isolated 256-bit Data Encryption Key (DEK) per field context."""
        if context not in self._dek_cache:
            hkdf = HKDF(
                algorithm=hashes.SHA256(),
                length=32,
                salt=None,
                info=context.encode("utf-8"),
            )
            self._dek_cache[context] = hkdf.derive(self._kek)
        return self._dek_cache[context]

    @staticmethod
    def _serialize_value(value: Any) -> bytes:
        """Deterministically serializes Python/BSON scalar or nested values to UTF-8 bytes."""
        return json.dumps(value, sort_keys=True, default=str).encode("utf-8")

    def encrypt_tier2_deterministic(self, field_name: str, value: Any) -> str:
        """Produces a deterministic hex token suitable for B-Tree equality indexing."""
        dek = self._derive_key(f"tier2-det:{field_name}")
        digest = hmac.new(dek, self._serialize_value(value), hashlib.sha256).hexdigest()
        return f"det:{digest}"

    def encrypt_tier3_randomized(self, field_name: str, value: Any) -> str:
        """Encrypts sensitive values using randomized AES-256-GCM with field-bound AAD."""
        dek = self._derive_key(f"tier3-rnd:{field_name}")
        aesgcm = AESGCM(dek)
        nonce = os.urandom(12)  # 96-bit unique IV per write
        aad = f"field:{field_name}".encode("utf-8")
        ciphertext = aesgcm.encrypt(nonce, self._serialize_value(value), aad)
        packed = base64.b64encode(nonce + ciphertext).decode("ascii")
        return f"rnd:{packed}"

    def decrypt_tier3_randomized(self, field_name: str, token: str) -> Any:
        """Decrypts a Tier 3 AES-256-GCM payload and verifies its authentication tag."""
        if not isinstance(token, str) or not token.startswith("rnd:"):
            return token
        raw = base64.b64decode(token[4:])
        nonce, ciphertext = raw[:12], raw[12:]
        dek = self._derive_key(f"tier3-rnd:{field_name}")
        aesgcm = AESGCM(dek)
        aad = f"field:{field_name}".encode("utf-8")
        plaintext_bytes = aesgcm.decrypt(nonce, ciphertext, aad)
        return json.loads(plaintext_bytes.decode("utf-8"))

    def compute_canonical_hmac(self, doc: Dict[str, Any]) -> str:
        """Computes a canonical SHA-256 HMAC over all document fields excluding '_hmac'."""
        payload = {k: v for k, v in doc.items() if k != "_hmac"}
        canonical_bytes = json.dumps(payload, sort_keys=True, default=str).encode("utf-8")
        return hmac.new(self._integrity_key, canonical_bytes, hashlib.sha256).hexdigest()

    def verify_canonical_hmac(self, doc: Dict[str, Any]) -> bool:
        """Verifies document integrity in constant time to prevent timing side-channels."""
        stored_tag = doc.get("_hmac")
        if not isinstance(stored_tag, str):
            return False
        expected_tag = self.compute_canonical_hmac(doc)
        return hmac.compare_digest(stored_tag, expected_tag)