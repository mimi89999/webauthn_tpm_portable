#!/usr/bin/env python3
"""
WebAuthn Portable Credentials - Pure Software Implementation
============================================================

No TPM required - uses software cryptography only.
"""

import hashlib
import struct
import os
from dataclasses import dataclass
from typing import Optional

from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import hashes, hmac as crypto_hmac
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature
from cryptography.hazmat.backends import default_backend


# =============================================================================
# Configuration
# =============================================================================

CREDENTIAL_MAGIC = b'WATP'
CREDENTIAL_VERSION = 0x01

# TPM Constants (for structure compatibility)
TPM2_ALG_SHA256 = 0x000b
TPM2_ALG_ECC = 0x0023
TPM2_ALG_NULL = 0x0010
TPM2_ALG_ECDSA = 0x0018
TPM2_ECC_NIST_P256 = 0x0003
TPMA_OBJECT_CHILD = 0x00040060


# =============================================================================
# Exceptions
# =============================================================================

class TPMError(Exception):
    """Base exception for TPM operations."""
    pass


class DependencyError(TPMError):
    """Required dependency not installed."""
    pass


class NotProvisionedError(TPMError):
    """Not provisioned with a parent key."""
    pass


class InvalidCredentialError(TPMError):
    """Credential is invalid or not from this authenticator."""
    pass


class RPMismatchError(TPMError):
    """Credential was not created for this relying party."""
    pass


# =============================================================================
# Result Types
# =============================================================================

@dataclass
class ProvisionResult:
    """Result of provisioning operation."""
    handle: str
    portable: bool


@dataclass
class CredentialResult:
    """Result of credential creation."""
    credential_id: bytes
    public_key: bytes
    rp_id: str


# =============================================================================
# Internal Data Structures
# =============================================================================

@dataclass
class Credential:
    rp_sig: bytes
    pub_blob: bytes
    priv_blob: bytes


@dataclass
class _SoftwareState:
    """Internal provisioning state."""
    seed_value: bytes
    parent_private: int
    parent_x: bytes
    parent_y: bytes


# Global state (simulates persistent TPM storage)
_state: Optional[_SoftwareState] = None


# =============================================================================
# KDFa (SP800-108) - TPM key derivation
# =============================================================================

def _kdfa(key: bytes, label: str, context_u: bytes, context_v: bytes, bits: int) -> bytes:
    """TPM KDFa - SP800-108 HMAC counter mode."""
    result = b""
    counter = 1
    bytes_needed = (bits + 7) // 8
    
    while len(result) < bytes_needed:
        h = crypto_hmac.HMAC(key, hashes.SHA256(), backend=default_backend())
        h.update(struct.pack(">I", counter))
        h.update(label.encode() if isinstance(label, str) else label)
        h.update(b"\x00")
        h.update(context_u or b"")
        h.update(context_v or b"")
        h.update(struct.pack(">I", bits))
        result += h.finalize()
        counter += 1
    
    return result[:bytes_needed]


# =============================================================================
# Credential Format Helpers
# =============================================================================

def is_our_credential(credential_id: bytes) -> bool:
    """Check if a credential ID belongs to this authenticator."""
    if len(credential_id) < 5:
        return False
    if credential_id[:4] != CREDENTIAL_MAGIC:
        return False
    if credential_id[4] != CREDENTIAL_VERSION:
        return False
    return True


def parse_credential(credential_id: bytes) -> Credential:
    """Parse credential ID into components."""
    if not is_our_credential(credential_id):
        raise InvalidCredentialError("Not a valid credential from this authenticator")
    
    offset = 5
    sig_len = struct.unpack('<H', credential_id[offset:offset + 2])[0]
    offset += 2
    rp_sig = credential_id[offset:offset + sig_len]
    offset += sig_len
    
    pub_len = struct.unpack('<H', credential_id[offset:offset + 2])[0]
    offset += 2
    pub_blob = credential_id[offset:offset + pub_len]
    offset += pub_len
    
    priv_blob = credential_id[offset:]
    return Credential(rp_sig, pub_blob, priv_blob)


def build_credential(cred: Credential) -> bytes:
    """Build credential ID from components."""
    return (CREDENTIAL_MAGIC + bytes([CREDENTIAL_VERSION]) +
            struct.pack('<H', len(cred.rp_sig)) + cred.rp_sig +
            struct.pack('<H', len(cred.pub_blob)) + cred.pub_blob +
            cred.priv_blob)


# =============================================================================
# TPM2B Structure Builders
# =============================================================================

def _build_tpm2b_public(x: bytes, y: bytes) -> bytes:
    """Build TPM2B_PUBLIC structure for ECC signing key."""
    public_area = b""
    public_area += struct.pack(">H", TPM2_ALG_ECC)
    public_area += struct.pack(">H", TPM2_ALG_SHA256)
    public_area += struct.pack(">I", TPMA_OBJECT_CHILD)
    public_area += struct.pack(">H", 0)  # authPolicy
    public_area += struct.pack(">H", TPM2_ALG_NULL)  # symmetric
    public_area += struct.pack(">H", TPM2_ALG_ECDSA)
    public_area += struct.pack(">H", TPM2_ALG_SHA256)
    public_area += struct.pack(">H", TPM2_ECC_NIST_P256)
    public_area += struct.pack(">H", TPM2_ALG_NULL)  # kdf
    public_area += struct.pack(">H", len(x)) + x
    public_area += struct.pack(">H", len(y)) + y
    return struct.pack(">H", len(public_area)) + public_area


def _build_tpm2b_private(seed_value: bytes, private_scalar: bytes, pub_blob: bytes) -> bytes:
    """Build TPM2B_PRIVATE structure."""
    public_area = pub_blob[2:]
    name = struct.pack(">H", TPM2_ALG_SHA256) + hashlib.sha256(public_area).digest()
    
    sensitive_area = b""
    sensitive_area += struct.pack(">H", TPM2_ALG_ECC)
    sensitive_area += struct.pack(">H", 32) + b"\x00" * 32  # authValue
    sensitive_area += struct.pack(">H", 0)  # seedValue
    sensitive_area += struct.pack(">H", len(private_scalar)) + private_scalar
    
    sensitive_blob = struct.pack(">H", len(sensitive_area)) + sensitive_area
    
    sym_key = _kdfa(seed_value, "STORAGE", name, b"", 128)
    iv = os.urandom(16)
    
    cipher = Cipher(algorithms.AES(sym_key), modes.CFB(iv), backend=default_backend())
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(sensitive_blob) + encryptor.finalize()
    
    iv_with_size = struct.pack(">H", 16) + iv
    
    hmac_key = _kdfa(seed_value, "INTEGRITY", b"", b"", 256)
    h = crypto_hmac.HMAC(hmac_key, hashes.SHA256(), backend=default_backend())
    h.update(iv_with_size)
    h.update(ciphertext)
    h.update(name)
    integrity = h.finalize()
    
    private_inner = (struct.pack(">H", len(integrity)) + integrity + 
                     iv_with_size + ciphertext)
    return struct.pack(">H", len(private_inner)) + private_inner


def _decrypt_tpm2b_private(seed_value: bytes, priv_blob: bytes, pub_blob: bytes) -> bytes:
    """Decrypt TPM2B_PRIVATE to extract ECC private scalar."""
    public_area = pub_blob[2:]
    name = struct.pack(">H", TPM2_ALG_SHA256) + hashlib.sha256(public_area).digest()
    
    priv_size = struct.unpack(">H", priv_blob[0:2])[0]
    inner = priv_blob[2:2+priv_size]
    
    offset = 0
    hmac_size = struct.unpack(">H", inner[offset:offset+2])[0]
    offset += 2
    integrity = inner[offset:offset+hmac_size]
    offset += hmac_size
    
    after_hmac = inner[offset:]
    iv_size = struct.unpack(">H", after_hmac[0:2])[0]
    iv = after_hmac[2:2+iv_size]
    ciphertext = after_hmac[2+iv_size:]
    
    hmac_key = _kdfa(seed_value, "INTEGRITY", b"", b"", 256)
    h = crypto_hmac.HMAC(hmac_key, hashes.SHA256(), backend=default_backend())
    h.update(after_hmac)
    h.update(name)
    try:
        h.verify(integrity)
    except Exception:
        raise InvalidCredentialError("HMAC verification failed - wrong seed or tampered blob")
    
    sym_key = _kdfa(seed_value, "STORAGE", name, b"", 128)
    cipher = Cipher(algorithms.AES(sym_key), modes.CFB(iv), backend=default_backend())
    decryptor = cipher.decryptor()
    sensitive_blob = decryptor.update(ciphertext) + decryptor.finalize()
    
    sensitive = sensitive_blob[2:]
    offset = 2
    auth_size = struct.unpack(">H", sensitive[offset:offset+2])[0]
    offset += 2 + auth_size
    seed_size = struct.unpack(">H", sensitive[offset:offset+2])[0]
    offset += 2 + seed_size
    scalar_size = struct.unpack(">H", sensitive[offset:offset+2])[0]
    return sensitive[offset+2:offset+2+scalar_size]


def _extract_pubkey_from_pub_blob(pub_blob: bytes) -> tuple:
    """Extract x, y coordinates from TPM2B_PUBLIC."""
    public_area = pub_blob[2:]
    offset = 20  # Skip to unique field
    x_size = struct.unpack(">H", public_area[offset:offset+2])[0]
    x = public_area[offset+2:offset+2+x_size].rjust(32, b'\x00')
    offset += 2 + x_size
    y_size = struct.unpack(">H", public_area[offset:offset+2])[0]
    y = public_area[offset+2:offset+2+y_size].rjust(32, b'\x00')
    return x, y


def verify_rp_binding(pub_blob: bytes, rp_sig: bytes, claimed_rp_id: str) -> bool:
    """Verify that credential was created for the claimed RP ID."""
    from cryptography.exceptions import InvalidSignature
    
    try:
        x, y = _extract_pubkey_from_pub_blob(pub_blob)
        
        pub_numbers = ec.EllipticCurvePublicNumbers(
            int.from_bytes(x, 'big'),
            int.from_bytes(y, 'big'),
            ec.SECP256R1()
        )
        pubkey = pub_numbers.public_key(default_backend())
        
        # Parse TPM signature format: [hash_alg:2][r_size:2][r][s_size:2][s]
        offset = 2  # Skip hash_alg
        r_size = struct.unpack(">H", rp_sig[offset:offset+2])[0]
        offset += 2
        r = int.from_bytes(rp_sig[offset:offset+r_size], 'big')
        offset += r_size
        s_size = struct.unpack(">H", rp_sig[offset:offset+2])[0]
        offset += 2
        s = int.from_bytes(rp_sig[offset:offset+s_size], 'big')
        
        der_sig = encode_dss_signature(r, s)
        rp_hash = hashlib.sha256(claimed_rp_id.encode()).digest()
        pubkey.verify(der_sig, rp_hash, ec.ECDSA(hashes.SHA256()))
        return True
        
    except (InvalidSignature, Exception):
        return False


# =============================================================================
# Public API
# =============================================================================

def is_provisioned() -> bool:
    """Check if provisioned with a seed."""
    return _state is not None


def provision_seed(seed_hex: str) -> ProvisionResult:
    """
    Provision with a seed.
    
    Args:
        seed_hex: Hex-encoded seed (minimum 32 bytes / 64 hex chars)
        
    Returns:
        ProvisionResult with handle and portability info
    """
    global _state
    
    try:
        seed = bytes.fromhex(seed_hex)
    except ValueError as e:
        raise ValueError(f"Invalid hex string: {e}")
    
    if len(seed) < 32:
        raise ValueError("Seed must be at least 32 bytes (64 hex characters)")
    
    # Derive parent material (same as TPM version)
    hkdf = HKDF(hashes.SHA256(), 32, b"webauthn-tpm", b"ecc-key", default_backend())
    d_bytes = hkdf.derive(seed)
    
    hkdf2 = HKDF(hashes.SHA256(), 32, b"webauthn-tpm", b"seed-value", default_backend())
    seed_value = hkdf2.derive(seed)
    
    P256_ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
    d = int.from_bytes(d_bytes, 'big') % (P256_ORDER - 1) + 1
    
    private_key = ec.derive_private_key(d, ec.SECP256R1(), default_backend())
    public_numbers = private_key.public_key().public_numbers()
    
    _state = _SoftwareState(
        seed_value=seed_value,
        parent_private=d,
        parent_x=public_numbers.x.to_bytes(32, 'big'),
        parent_y=public_numbers.y.to_bytes(32, 'big')
    )
    
    return ProvisionResult(handle="software", portable=True)


def create_credential(rp_id: str, user_id: str = "") -> CredentialResult:
    """
    Create a new credential for a relying party.
    
    Args:
        rp_id: Relying party identifier (domain)
        user_id: Optional user identifier (unused in software impl)
        
    Returns:
        CredentialResult with credential_id, public_key, and rp_id
    """
    if not is_provisioned():
        raise NotProvisionedError("Not provisioned. Call provision_seed() first.")
    
    try:
        # Generate random ECC key
        private_key = ec.generate_private_key(ec.SECP256R1(), default_backend())
        private_numbers = private_key.private_numbers()
        public_numbers = private_numbers.public_numbers
        
        d = private_numbers.private_value
        x = public_numbers.x.to_bytes(32, 'big')
        y = public_numbers.y.to_bytes(32, 'big')
        private_scalar = d.to_bytes(32, 'big')
        
        pub_blob = _build_tpm2b_public(x, y)
        priv_blob = _build_tpm2b_private(_state.seed_value, private_scalar, pub_blob)
        
        # Sign RP ID hash
        rp_hash = hashlib.sha256(rp_id.encode()).digest()
        der_sig = private_key.sign(rp_hash, ec.ECDSA(hashes.SHA256()))
        
        # Convert DER to TPM signature format
        r, s = decode_dss_signature(der_sig)
        r_bytes = r.to_bytes(32, 'big')
        s_bytes = s.to_bytes(32, 'big')
        rp_sig = (struct.pack(">H", TPM2_ALG_SHA256) +
                  struct.pack(">H", 32) + r_bytes +
                  struct.pack(">H", 32) + s_bytes)
        
        cred = Credential(rp_sig, pub_blob, priv_blob)
        cred_id = build_credential(cred)
        
        return CredentialResult(
            credential_id=cred_id,
            public_key=b'\x04' + x + y,
            rp_id=rp_id
        )
        
    except Exception as e:
        raise TPMError(f"Credential creation failed: {e}") from e


def sign_challenge(credential_id: bytes, rp_id: str, challenge: bytes) -> bytes:
    """
    Sign a challenge with a credential.
    
    Args:
        credential_id: The credential ID (raw bytes)
        rp_id: Relying party identifier
        challenge: Challenge to sign
        
    Returns:
        DER-encoded ECDSA signature
    """
    if not is_provisioned():
        raise NotProvisionedError("Not provisioned")
    
    parsed = parse_credential(credential_id)
    
    if not verify_rp_binding(parsed.pub_blob, parsed.rp_sig, rp_id):
        raise RPMismatchError("Credential was not created for this relying party")
    
    try:
        private_scalar = _decrypt_tpm2b_private(_state.seed_value, parsed.priv_blob, parsed.pub_blob)
        
        d = int.from_bytes(private_scalar, 'big')
        private_key = ec.derive_private_key(d, ec.SECP256R1(), default_backend())
        
        # Sign (library handles hashing)
        signature = private_key.sign(challenge, ec.ECDSA(hashes.SHA256()))
        return signature
        
    except (InvalidCredentialError, RPMismatchError, NotProvisionedError):
        raise
    except Exception as e:
        raise TPMError(f"Signing failed: {e}") from e


def get_public_key(credential_id: bytes, rp_id: str) -> bytes:
    """
    Extract public key from a credential.
    
    Args:
        credential_id: The credential ID (raw bytes)
        rp_id: Relying party identifier (for validation)
        
    Returns:
        Uncompressed public key (65 bytes: 0x04 || x || y)
    """
    parsed = parse_credential(credential_id)
    
    if not verify_rp_binding(parsed.pub_blob, parsed.rp_sig, rp_id):
        raise RPMismatchError("Credential was not created for this relying party")
    
    x, y = _extract_pubkey_from_pub_blob(parsed.pub_blob)
    return b'\x04' + x + y


def clear_provisioning() -> None:
    """Clear provisioning state."""
    global _state
    _state = None
