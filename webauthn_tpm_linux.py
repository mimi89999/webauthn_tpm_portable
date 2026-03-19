#!/usr/bin/env python3
"""
WebAuthn TPM Portable Credentials
=================================

Portable credentials across TPMs via controlled seedValue:
1. Import deterministic parent (with seedValue) to each TPM
2. Create child signing keys under parent (TPM generates internally)
3. Child blobs work on ANY TPM with same parent

Security: Master seed in RAM during provisioning ONLY.
After that, NO secrets ever leave TPM.
"""

import struct
import hashlib
from dataclasses import dataclass
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.backends import default_backend


# =============================================================================
# Configuration
# =============================================================================

PARENT_HANDLE = 0x81000102

CREDENTIAL_MAGIC = b'WATP'
CREDENTIAL_VERSION = 0x01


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
    """TPM is not provisioned with a parent key."""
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
# Data Structures
# =============================================================================

@dataclass
class ParentMaterial:
    private: bytes
    pub_x: bytes
    pub_y: bytes
    seed_value: bytes


@dataclass
class Credential:
    rp_sig: bytes
    pub_blob: bytes
    priv_blob: bytes


# =============================================================================
# Key Derivation
# =============================================================================

def derive_parent_material(seed: bytes) -> ParentMaterial:
    """Derive deterministic parent from seed."""
    hkdf = HKDF(hashes.SHA256(), 32, b"webauthn-tpm", b"ecc-key", default_backend())
    scalar_bytes = hkdf.derive(seed)
    
    P256_ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
    scalar = int.from_bytes(scalar_bytes, 'big') % (P256_ORDER - 1) + 1
    private = scalar.to_bytes(32, 'big')
    
    key = ec.derive_private_key(scalar, ec.SECP256R1(), default_backend())
    nums = key.public_key().public_numbers()
    pub_x = nums.x.to_bytes(32, 'big')
    pub_y = nums.y.to_bytes(32, 'big')
    
    hkdf2 = HKDF(hashes.SHA256(), 32, b"webauthn-tpm", b"seed-value", default_backend())
    seed_value = hkdf2.derive(seed)
    
    return ParentMaterial(private, pub_x, pub_y, seed_value)


# =============================================================================
# Credential Parsing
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
    
    offset = 5  # After magic + version
    
    # Signature length + data
    sig_len = struct.unpack('<H', credential_id[offset:offset + 2])[0]
    offset += 2
    rp_sig = credential_id[offset:offset + sig_len]
    offset += sig_len
    
    # Public blob length + data
    pub_len = struct.unpack('<H', credential_id[offset:offset + 2])[0]
    offset += 2
    pub_blob = credential_id[offset:offset + pub_len]
    offset += pub_len
    
    # Private blob (rest)
    priv_blob = credential_id[offset:]
    
    return Credential(rp_sig, pub_blob, priv_blob)


def build_credential(cred: Credential) -> bytes:
    """Build credential ID from components."""
    return (CREDENTIAL_MAGIC + bytes([CREDENTIAL_VERSION]) +
            struct.pack('<H', len(cred.rp_sig)) + cred.rp_sig +
            struct.pack('<H', len(cred.pub_blob)) + cred.pub_blob +
            cred.priv_blob)


def verify_rp_binding(pub_blob_bytes: bytes, rp_sig_bytes: bytes, claimed_rp_id: str) -> bool:
    """
    Verify that credential was created for the claimed RP ID.
    Uses software ECDSA verification - no TPM calls.
    """
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
    from tpm2_pytss.types import TPM2B_PUBLIC, TPMS_SIGNATURE_ECC
    
    try:
        # Extract public key from pub_blob
        pub_blob = TPM2B_PUBLIC.unmarshal(pub_blob_bytes)[0]
        x = bytes(pub_blob.publicArea.unique.ecc.x).rjust(32, b'\x00')
        y = bytes(pub_blob.publicArea.unique.ecc.y).rjust(32, b'\x00')
        
        # Build EC public key
        pub_numbers = ec.EllipticCurvePublicNumbers(
            int.from_bytes(x, 'big'),
            int.from_bytes(y, 'big'),
            ec.SECP256R1()
        )
        pubkey = pub_numbers.public_key(default_backend())
        
        # Unmarshal TPM signature and convert to DER
        rp_sig = TPMS_SIGNATURE_ECC.unmarshal(rp_sig_bytes)[0]
        r = int.from_bytes(bytes(rp_sig.signatureR), 'big')
        s = int.from_bytes(bytes(rp_sig.signatureS), 'big')
        der_sig = encode_dss_signature(r, s)
        
        # Verify signature over full RP ID hash
        rp_hash = hashlib.sha256(claimed_rp_id.encode()).digest()
        pubkey.verify(der_sig, rp_hash, ec.ECDSA(hashes.SHA256()))
        return True
        
    except (InvalidSignature, Exception):
        return False


def is_provisioned() -> bool:
    """Check if parent key exists at PARENT_HANDLE."""
    try:
        from tpm2_pytss import ESAPI
        from tpm2_pytss.constants import TPM2_CAP
        with ESAPI() as ectx:
            _, cap_data = ectx.get_capability(TPM2_CAP.HANDLES, PARENT_HANDLE, 1)
            return bool(cap_data.data.handles and PARENT_HANDLE in cap_data.data.handles)
    except:
        return False


# =============================================================================
# Public API
# =============================================================================

def provision_seed(seed_hex: str) -> ProvisionResult:
    """
    Import portable parent to TPM.
    Args:
        seed_hex: Hex-encoded seed (minimum 32 bytes / 64 hex chars)
        
    Returns:
        ProvisionResult with handle and portability info
        
    Raises:
        ValueError: If seed is too short or invalid hex
        DependencyError: If tpm2-pytss is not installed
        TPMError: If TPM operation fails
    """
    from tpm2_pytss import ESAPI
    from tpm2_pytss.types import (
        TPM2B_PUBLIC, TPM2B_SENSITIVE_CREATE, TPM2B_SENSITIVE,
        TPMT_SYM_DEF_OBJECT, TPMT_PUBLIC, TPMU_PUBLIC_PARMS,
        TPMS_ECC_PARMS, TPMT_ECC_SCHEME, TPMT_KDF_SCHEME,
        TPMU_PUBLIC_ID, TPMS_ECC_POINT, TPM2B_ECC_PARAMETER,
        TPMU_SYM_KEY_BITS, TPMU_SYM_MODE
    )
    from tpm2_pytss.constants import TPM2_ALG, TPM2_ECC, TPMA_OBJECT, ESYS_TR, TPM2_CAP
    
    try:
        seed = bytes.fromhex(seed_hex)
    except ValueError as e:
        raise ValueError(f"Invalid hex string: {e}")
    
    if len(seed) < 32:
        raise ValueError("Seed must be at least 32 bytes (64 hex characters)")
    
    parent = derive_parent_material(seed)
    
    # Build storage parent public using proper type constructors
    # For imported keys: NO fixedTPM, NO fixedParent, NO sensitivedataorigin
    parent_public = TPM2B_PUBLIC(
        publicArea=TPMT_PUBLIC(
            type=TPM2_ALG.ECC,
            nameAlg=TPM2_ALG.SHA256,
            objectAttributes=(TPMA_OBJECT.RESTRICTED | TPMA_OBJECT.DECRYPT |
                             TPMA_OBJECT.USERWITHAUTH),
            parameters=TPMU_PUBLIC_PARMS(
                eccDetail=TPMS_ECC_PARMS(
                    symmetric=TPMT_SYM_DEF_OBJECT(
                        algorithm=TPM2_ALG.AES,
                        keyBits=TPMU_SYM_KEY_BITS(aes=128),
                        mode=TPMU_SYM_MODE(aes=TPM2_ALG.CFB)
                    ),
                    scheme=TPMT_ECC_SCHEME(scheme=TPM2_ALG.NULL),
                    curveID=TPM2_ECC.NIST_P256,
                    kdf=TPMT_KDF_SCHEME(scheme=TPM2_ALG.NULL)
                )
            ),
            unique=TPMU_PUBLIC_ID(
                ecc=TPMS_ECC_POINT(
                    x=TPM2B_ECC_PARAMETER(parent.pub_x),
                    y=TPM2B_ECC_PARAMETER(parent.pub_y)
                )
            )
        )
    )
    
    try:
        with ESAPI() as ectx:
            # Primary as import parent
            primary_h, primary_pub, _, _, _ = ectx.create_primary(
                TPM2B_SENSITIVE_CREATE(), "ecc256:aes128cfb", ESYS_TR.OWNER)
            
            try:
                from tpm2_pytss.utils import wrap
                
                # Build sensitive with controlled seedValue
                sens = TPM2B_SENSITIVE()
                sens.sensitiveArea.sensitiveType = TPM2_ALG.ECC
                sens.sensitiveArea.authValue = b""
                sens.sensitiveArea.seedValue = parent.seed_value
                sens.sensitiveArea.sensitive.ecc = parent.private
                
                enc_key, duplicate, sym_seed = wrap(
                    newparent=primary_pub.publicArea, public=parent_public, sensitive=sens)
                
                imported_priv = ectx.import_(
                    primary_h, enc_key, parent_public, duplicate, sym_seed,
                    TPMT_SYM_DEF_OBJECT(algorithm=TPM2_ALG.NULL))
                
                loaded_h = ectx.load(primary_h, imported_priv, parent_public)
                portable = True
                
            except (ImportError, AttributeError, TypeError) as e:
                # Fallback: load_external
                sens = TPM2B_SENSITIVE()
                sens.sensitiveArea.sensitiveType = TPM2_ALG.ECC
                sens.sensitiveArea.authValue = b""
                sens.sensitiveArea.seedValue = parent.seed_value
                sens.sensitiveArea.sensitive.ecc = parent.private
                
                ext_public = TPM2B_PUBLIC(
                    publicArea=TPMT_PUBLIC(
                        type=TPM2_ALG.ECC,
                        nameAlg=TPM2_ALG.SHA256,
                        objectAttributes=(TPMA_OBJECT.RESTRICTED | TPMA_OBJECT.DECRYPT |
                                         TPMA_OBJECT.USERWITHAUTH),
                        parameters=TPMU_PUBLIC_PARMS(
                            eccDetail=TPMS_ECC_PARMS(
                                symmetric=TPMT_SYM_DEF_OBJECT(
                                    algorithm=TPM2_ALG.AES,
                                    keyBits=TPMU_SYM_KEY_BITS(aes=128),
                                    mode=TPMU_SYM_MODE(aes=TPM2_ALG.CFB)
                                ),
                                scheme=TPMT_ECC_SCHEME(scheme=TPM2_ALG.NULL),
                                curveID=TPM2_ECC.NIST_P256,
                                kdf=TPMT_KDF_SCHEME(scheme=TPM2_ALG.NULL)
                            )
                        ),
                        unique=TPMU_PUBLIC_ID(
                            ecc=TPMS_ECC_POINT(
                                x=TPM2B_ECC_PARAMETER(parent.pub_x),
                                y=TPM2B_ECC_PARAMETER(parent.pub_y)
                            )
                        )
                    )
                )
                
                loaded_h = ectx.load_external(sens, ext_public, ESYS_TR.NULL)
                ectx.flush_context(primary_h)
                
                _, cap_data = ectx.get_capability(TPM2_CAP.HANDLES, PARENT_HANDLE, 1)
                if cap_data.data.handles and PARENT_HANDLE in cap_data.data.handles:
                    old = ectx.tr_from_tpmpublic(PARENT_HANDLE)
                    ectx.evict_control(ESYS_TR.OWNER, old, PARENT_HANDLE)
                
                ectx.evict_control(ESYS_TR.OWNER, loaded_h, PARENT_HANDLE)
                ectx.flush_context(loaded_h)
                
                return ProvisionResult(
                    handle=hex(PARENT_HANDLE),
                    portable=False
                )
            
            _, cap_data = ectx.get_capability(TPM2_CAP.HANDLES, PARENT_HANDLE, 1)
            if cap_data.data.handles and PARENT_HANDLE in cap_data.data.handles:
                old = ectx.tr_from_tpmpublic(PARENT_HANDLE)
                ectx.evict_control(ESYS_TR.OWNER, old, PARENT_HANDLE)
            
            ectx.evict_control(ESYS_TR.OWNER, loaded_h, PARENT_HANDLE)
            ectx.flush_context(loaded_h)
            ectx.flush_context(primary_h)
            
            return ProvisionResult(handle=hex(PARENT_HANDLE), portable=True)
            
    except Exception as e:
        raise TPMError(f"Provisioning failed: {e}") from e


def create_credential(rp_id: str, user_id: str = "") -> CredentialResult:
    """
    Create a new credential for a relying party.
    Args:
        rp_id: Relying party identifier (domain)
        user_id: Optional user identifier
        
    Returns:
        CredentialResult with credential_id, public_key, and rp_id
        
    Raises:
        NotProvisionedError: If TPM is not provisioned
        DependencyError: If tpm2-pytss is not installed
        TPMError: If TPM operation fails
    """
    from tpm2_pytss import ESAPI
    from tpm2_pytss.types import (
        TPM2B_PUBLIC, TPM2B_SENSITIVE_CREATE, TPM2B_MAX_BUFFER,
        TPMT_PUBLIC, TPMU_PUBLIC_PARMS, TPMS_ECC_PARMS, 
        TPMT_SYM_DEF_OBJECT, TPMT_ECC_SCHEME, TPMS_SCHEME_HASH, 
        TPMT_KDF_SCHEME, TPMU_PUBLIC_ID, TPMS_ECC_POINT, 
        TPM2B_ECC_PARAMETER, TPMU_ASYM_SCHEME,
        TPMT_SIG_SCHEME, TPMU_SIG_SCHEME
    )
    from tpm2_pytss.constants import TPM2_ALG, TPM2_ECC, TPMA_OBJECT, ESYS_TR
    
    if not is_provisioned():
        raise NotProvisionedError("TPM not provisioned. Call provision_seed() first.")
    
    try:
        with ESAPI() as ectx:
            parent_h = ectx.tr_from_tpmpublic(PARENT_HANDLE)
            
            # Signing key template
            # Note: Cannot use fixedTPM|fixedParent because parent (imported) lacks them
            template = TPM2B_PUBLIC(
                publicArea=TPMT_PUBLIC(
                    type=TPM2_ALG.ECC,
                    nameAlg=TPM2_ALG.SHA256,
                    objectAttributes=(TPMA_OBJECT.SENSITIVEDATAORIGIN | 
                                     TPMA_OBJECT.USERWITHAUTH |
                                     TPMA_OBJECT.SIGN_ENCRYPT),
                    parameters=TPMU_PUBLIC_PARMS(
                        eccDetail=TPMS_ECC_PARMS(
                            symmetric=TPMT_SYM_DEF_OBJECT(algorithm=TPM2_ALG.NULL),
                            scheme=TPMT_ECC_SCHEME(
                                scheme=TPM2_ALG.ECDSA,
                                details=TPMU_ASYM_SCHEME(
                                    ecdsa=TPMS_SCHEME_HASH(hashAlg=TPM2_ALG.SHA256)
                                )
                            ),
                            curveID=TPM2_ECC.NIST_P256,
                            kdf=TPMT_KDF_SCHEME(scheme=TPM2_ALG.NULL)
                        )
                    ),
                    unique=TPMU_PUBLIC_ID(
                        ecc=TPMS_ECC_POINT(
                            x=TPM2B_ECC_PARAMETER(b""),
                            y=TPM2B_ECC_PARAMETER(b"")
                        )
                    )
                )
            )
            
            priv_blob, pub_blob, _, _, _ = ectx.create(
                parent_h, TPM2B_SENSITIVE_CREATE(), template)
            
            key_h = ectx.load(parent_h, priv_blob, pub_blob)
            
            rp_hash = hashlib.sha256(rp_id.encode()).digest()
            digest, ticket = ectx.hash(
                TPM2B_MAX_BUFFER(buffer=rp_hash),
                TPM2_ALG.SHA256,
                ESYS_TR.OWNER
            )
            
            scheme = TPMT_SIG_SCHEME(
                scheme=TPM2_ALG.ECDSA,
                details=TPMU_SIG_SCHEME(
                    ecdsa=TPMS_SCHEME_HASH(hashAlg=TPM2_ALG.SHA256)
                )
            )
            
            sig = ectx.sign(key_h, digest, scheme, ticket)
            ectx.flush_context(key_h)
            
            rp_sig = sig.signature.ecdsa.marshal()
            
            x = bytes(pub_blob.publicArea.unique.ecc.x).rjust(32, b'\x00')
            y = bytes(pub_blob.publicArea.unique.ecc.y).rjust(32, b'\x00')
            
            priv_bytes, pub_bytes = priv_blob.marshal(), pub_blob.marshal()
            
            cred = Credential(rp_sig, pub_bytes, priv_bytes)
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
        
    Raises:
        NotProvisionedError: If TPM is not provisioned
        InvalidCredentialError: If credential is invalid
        RPMismatchError: If credential was not created for this RP
        DependencyError: If tpm2-pytss is not installed
        TPMError: If TPM operation fails
    """
    from tpm2_pytss import ESAPI
    from tpm2_pytss.types import (
        TPM2B_PUBLIC, TPM2B_PRIVATE, TPM2B_MAX_BUFFER,
        TPMT_SIG_SCHEME, TPMU_SIG_SCHEME, TPMS_SCHEME_HASH
    )
    from tpm2_pytss.constants import TPM2_ALG, ESYS_TR
    
    if not is_provisioned():
        raise NotProvisionedError("TPM not provisioned")
    
    parsed = parse_credential(credential_id)  # Raises InvalidCredentialError
    
    if not verify_rp_binding(parsed.pub_blob, parsed.rp_sig, rp_id):
        raise RPMismatchError("Credential was not created for this relying party")
    
    try:
        pub_blob = TPM2B_PUBLIC.unmarshal(parsed.pub_blob)[0]
        priv_blob = TPM2B_PRIVATE.unmarshal(parsed.priv_blob)[0]
        
        with ESAPI() as ectx:
            parent_h = ectx.tr_from_tpmpublic(PARENT_HANDLE)
            key_h = ectx.load(parent_h, priv_blob, pub_blob)
            
            digest, ticket = ectx.hash(
                TPM2B_MAX_BUFFER(buffer=challenge),
                TPM2_ALG.SHA256,
                ESYS_TR.OWNER
            )
            
            scheme = TPMT_SIG_SCHEME(
                scheme=TPM2_ALG.ECDSA,
                details=TPMU_SIG_SCHEME(
                    ecdsa=TPMS_SCHEME_HASH(hashAlg=TPM2_ALG.SHA256)
                )
            )
            sig = ectx.sign(key_h, digest, scheme, ticket)
            ectx.flush_context(key_h)
            
            r = int.from_bytes(bytes(sig.signature.ecdsa.signatureR), 'big')
            s = int.from_bytes(bytes(sig.signature.ecdsa.signatureS), 'big')
            
            def der_int(n):
                b = n.to_bytes((n.bit_length() + 7) // 8, 'big') or b'\x00'
                return (b'\x00' + b) if b[0] & 0x80 else b
            
            r_d, s_d = der_int(r), der_int(s)
            seq = b'\x02' + bytes([len(r_d)]) + r_d + b'\x02' + bytes([len(s_d)]) + s_d
            
            return b'\x30' + bytes([len(seq)]) + seq
            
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
        
    Raises:
        InvalidCredentialError: If credential is invalid
        RPMismatchError: If credential was not created for this RP
    """
    from tpm2_pytss.types import TPM2B_PUBLIC
    
    parsed = parse_credential(credential_id)
    
    if not verify_rp_binding(parsed.pub_blob, parsed.rp_sig, rp_id):
        raise RPMismatchError("Credential was not created for this relying party")
    
    pub = TPM2B_PUBLIC.unmarshal(parsed.pub_blob)[0]
    x = bytes(pub.publicArea.unique.ecc.x).rjust(32, b'\x00')
    y = bytes(pub.publicArea.unique.ecc.y).rjust(32, b'\x00')
    
    return b'\x04' + x + y


def clear_provisioning() -> None:
    """
    Remove the portable parent key from TPM.
    Raises:
        TPMError: If operation fails
    """
    try:
        from tpm2_pytss import ESAPI
        from tpm2_pytss.constants import ESYS_TR
        with ESAPI() as ectx:
            h = ectx.tr_from_tpmpublic(PARENT_HANDLE)
            ectx.evict_control(ESYS_TR.OWNER, h, PARENT_HANDLE)
    except Exception as e:
        raise TPMError(f"Failed to clear provisioning: {e}") from e
