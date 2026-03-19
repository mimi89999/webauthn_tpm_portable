#!/usr/bin/env python3
"""
WebAuthn Portable Credentials - Cross-Platform TPM Backend
===========================================================

Uses raw TPM commands via:
  - Windows: TBS (TPM Base Services)
  - Linux: /dev/tpmrm0 or /dev/tpm0
"""

import struct
import hashlib
import os
import platform
import secrets
from dataclasses import dataclass
from typing import Tuple

from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.concatkdf import ConcatKDFHash
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import hashes, hmac as crypto_hmac
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from cryptography.hazmat.backends import default_backend


# =============================================================================
# Configuration
# =============================================================================

CREDENTIAL_MAGIC = b'WATP'
CREDENTIAL_VERSION = 0x01
PARENT_HANDLE = 0x81000102

IS_WINDOWS = platform.system() == "Windows"

# TPM Constants
TPM2_ST_NO_SESSIONS = 0x8001
TPM2_ST_SESSIONS = 0x8002

TPM2_CC_CREATE_PRIMARY = 0x00000131
TPM2_CC_IMPORT = 0x00000156
TPM2_CC_CREATE = 0x00000153
TPM2_CC_LOAD = 0x00000157
TPM2_CC_SIGN = 0x0000015D
TPM2_CC_FLUSH_CONTEXT = 0x00000165
TPM2_CC_GET_CAPABILITY = 0x0000017A
TPM2_CC_HASH = 0x0000017D
TPM2_CC_EVICT_CONTROL = 0x00000120

TPM2_RH_NULL = 0x40000007
TPM2_RH_OWNER = 0x40000001
TPM2_RS_PW = 0x40000009

TPM2_ALG_SHA256 = 0x000B
TPM2_ALG_AES = 0x0006
TPM2_ALG_CFB = 0x0043
TPM2_ALG_ECC = 0x0023
TPM2_ALG_NULL = 0x0010
TPM2_ALG_ECDSA = 0x0018
TPM2_ECC_NIST_P256 = 0x0003

TPM2_CAP_HANDLES = 0x00000001

# Object attributes
TPMA_OBJECT_RESTRICTED = 0x00010000
TPMA_OBJECT_DECRYPT = 0x00020000
TPMA_OBJECT_SIGN = 0x00040000
TPMA_OBJECT_USERWITHAUTH = 0x00000040
TPMA_OBJECT_SENSITIVEDATAORIGIN = 0x00000020


# =============================================================================
# Exceptions
# =============================================================================

class TPMError(Exception):
    pass

class DependencyError(TPMError):
    pass

class NotProvisionedError(TPMError):
    pass

class InvalidCredentialError(TPMError):
    pass

class RPMismatchError(TPMError):
    pass


# =============================================================================
# Result Types
# =============================================================================

@dataclass
class ProvisionResult:
    handle: str
    portable: bool

@dataclass
class CredentialResult:
    credential_id: bytes
    public_key: bytes
    rp_id: str

@dataclass
class Credential:
    rp_sig: bytes
    pub_blob: bytes
    priv_blob: bytes

@dataclass
class ParentMaterial:
    private: bytes
    pub_x: bytes
    pub_y: bytes
    seed_value: bytes


# =============================================================================
# TPM Transport Layer
# =============================================================================

class _TPMTransport:
    def send(self, cmd: bytes) -> bytes:
        raise NotImplementedError
    def close(self):
        pass


class _WindowsTBS(_TPMTransport):
    def __init__(self):
        import ctypes
        from ctypes import wintypes
        
        self._tbs = ctypes.windll.tbs
        self._tbs.Tbsi_Context_Create.restype = wintypes.DWORD
        self._tbs.Tbsip_Submit_Command.restype = wintypes.DWORD
        
        class Params(ctypes.Structure):
            _fields_ = [("version", wintypes.UINT), ("flags", wintypes.UINT)]
        
        self._ctx = ctypes.c_void_p()
        params = Params(version=2, flags=4)
        result = self._tbs.Tbsi_Context_Create(ctypes.byref(params), ctypes.byref(self._ctx))
        if result != 0:
            raise TPMError(f"TBS open failed: 0x{result:08X}")
        
        self._ctypes = ctypes
        self._wintypes = wintypes
    
    def send(self, cmd: bytes) -> bytes:
        cmd_buf = (self._ctypes.c_ubyte * len(cmd))(*cmd)
        resp_buf = (self._ctypes.c_ubyte * 4096)()
        resp_len = self._wintypes.UINT(4096)
        
        result = self._tbs.Tbsip_Submit_Command(
            self._ctx, 0, 200, cmd_buf, len(cmd), resp_buf, self._ctypes.byref(resp_len)
        )
        if result != 0:
            raise TPMError(f"TBS send failed: 0x{result:08X}")
        return bytes(resp_buf[:resp_len.value])
    
    def close(self):
        if self._ctx:
            self._tbs.Tbsip_Context_Close(self._ctx)
            self._ctx = None


class _LinuxDevice(_TPMTransport):
    def __init__(self):
        for path in ["/dev/tpmrm0", "/dev/tpm0"]:
            if os.path.exists(path):
                self._fd = os.open(path, os.O_RDWR)
                self._path = path
                return
        raise TPMError("No TPM device found (/dev/tpmrm0 or /dev/tpm0)")
    
    def send(self, cmd: bytes) -> bytes:
        os.write(self._fd, cmd)
        return os.read(self._fd, 4096)
    
    def close(self):
        if hasattr(self, '_fd') and self._fd:
            os.close(self._fd)
            self._fd = None


def _get_transport() -> _TPMTransport:
    if IS_WINDOWS:
        return _WindowsTBS()
    else:
        return _LinuxDevice()


# =============================================================================
# TPM Response Helpers
# =============================================================================

def _tpm_rc_success(response: bytes) -> bool:
    if len(response) < 10:
        return False
    return struct.unpack(">I", response[6:10])[0] == 0

def _tpm_get_rc(response: bytes) -> int:
    return struct.unpack(">I", response[6:10])[0]


# =============================================================================
# Cryptographic Helpers (matching tpm2-pytss internal.crypto)
# =============================================================================

def _kdfe(hash_alg: int, z: bytes, label: bytes, party_u: bytes, party_v: bytes, bits: int) -> bytes:
    """KDFe - NIST SP800-56A Concat KDF (used for ECDH seed derivation)."""
    klen = bits // 8
    otherinfo = label + party_u + party_v
    kdf = ConcatKDFHash(
        algorithm=hashes.SHA256(),
        length=klen,
        otherinfo=otherinfo,
        backend=default_backend()
    )
    return kdf.derive(z)


def _kdfa(hash_alg: int, key: bytes, label: bytes, context_u: bytes, context_v: bytes, bits: int) -> bytes:
    """KDFa - SP800-108 HMAC counter mode (used for symmetric key derivation)."""
    result = b""
    counter = 1
    bytes_needed = bits // 8
    
    while len(result) < bytes_needed:
        h = crypto_hmac.HMAC(key, hashes.SHA256(), backend=default_backend())
        h.update(struct.pack(">I", counter))
        h.update(label)
        h.update(b"\x00")
        h.update(context_u)
        h.update(context_v)
        h.update(struct.pack(">I", bits))
        result += h.finalize()
        counter += 1
    
    return result[:bytes_needed]


def _aes_cfb_encrypt(key: bytes, plaintext: bytes) -> bytes:
    """AES-CFB encryption with zero IV."""
    iv = b'\x00' * 16
    cipher = Cipher(algorithms.AES(key), modes.CFB(iv), backend=default_backend())
    encryptor = cipher.encryptor()
    return encryptor.update(plaintext) + encryptor.finalize()


def _hmac_sha256(key: bytes, data: bytes) -> bytes:
    """HMAC-SHA256."""
    h = crypto_hmac.HMAC(key, hashes.SHA256(), backend=default_backend())
    h.update(data)
    return h.finalize()


# =============================================================================
# Key Derivation
# =============================================================================

def derive_parent_material(seed: bytes) -> ParentMaterial:
    """Derive deterministic parent from seed (matches Linux implementation)."""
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
# TPM Structure Builders
# =============================================================================

def _build_tpmt_public_storage(pub_x: bytes, pub_y: bytes) -> bytes:
    """Build TPMT_PUBLIC for ECC storage parent (no size prefix)."""
    public = struct.pack(">H", TPM2_ALG_ECC)  # type
    public += struct.pack(">H", TPM2_ALG_SHA256)  # nameAlg
    public += struct.pack(">I", TPMA_OBJECT_RESTRICTED | TPMA_OBJECT_DECRYPT | TPMA_OBJECT_USERWITHAUTH)
    public += struct.pack(">H", 0)  # authPolicy size
    # TPMS_ECC_PARMS
    public += struct.pack(">H", TPM2_ALG_AES)  # symmetric algorithm
    public += struct.pack(">H", 128)  # key bits
    public += struct.pack(">H", TPM2_ALG_CFB)  # mode
    public += struct.pack(">H", TPM2_ALG_NULL)  # scheme
    public += struct.pack(">H", TPM2_ECC_NIST_P256)  # curveID
    public += struct.pack(">H", TPM2_ALG_NULL)  # kdf
    # unique
    public += struct.pack(">H", len(pub_x)) + pub_x
    public += struct.pack(">H", len(pub_y)) + pub_y
    return public


def _build_tpm2b_public_storage(pub_x: bytes, pub_y: bytes) -> bytes:
    """Build TPM2B_PUBLIC for ECC storage parent."""
    public = _build_tpmt_public_storage(pub_x, pub_y)
    return struct.pack(">H", len(public)) + public


def _compute_name(tpmt_public: bytes) -> bytes:
    """Compute TPM name from TPMT_PUBLIC."""
    return struct.pack(">H", TPM2_ALG_SHA256) + hashlib.sha256(tpmt_public).digest()


def _marshal_tpm2b_sensitive(parent: ParentMaterial) -> bytes:
    """Marshal TPM2B_SENSITIVE for storage parent."""
    # TPMT_SENSITIVE
    sensitive = struct.pack(">H", TPM2_ALG_ECC)  # sensitiveType
    sensitive += struct.pack(">H", 0)  # authValue size
    sensitive += struct.pack(">H", len(parent.seed_value)) + parent.seed_value
    sensitive += struct.pack(">H", len(parent.private)) + parent.private
    # TPM2B_SENSITIVE
    return struct.pack(">H", len(sensitive)) + sensitive


# =============================================================================
# Wrap Function (matches tpm2-pytss utils.wrap)
# =============================================================================

def _wrap_for_import(parent: ParentMaterial, primary_pub_x: bytes, primary_pub_y: bytes) -> Tuple[bytes, bytes, bytes]:
    """
    Wrap sensitive data for TPM2_Import.
    
    Returns: (encryption_key, duplicate, in_sym_seed)
    - encryption_key: empty for NULL inner encryption
    - duplicate: HMAC + encrypted sensitive
    - in_sym_seed: ephemeral public point for ECDH
    """
    # Generate ephemeral ECC key for ECDH
    ephemeral_key = ec.generate_private_key(ec.SECP256R1(), default_backend())
    ephemeral_nums = ephemeral_key.public_key().public_numbers()
    ephemeral_x = ephemeral_nums.x.to_bytes(32, 'big')
    ephemeral_y = ephemeral_nums.y.to_bytes(32, 'big')
    
    # ECDH: compute shared secret Z
    primary_pub_nums = ec.EllipticCurvePublicNumbers(
        int.from_bytes(primary_pub_x, 'big'),
        int.from_bytes(primary_pub_y, 'big'),
        ec.SECP256R1()
    )
    primary_pub_key = primary_pub_nums.public_key(default_backend())
    z = ephemeral_key.exchange(ec.ECDH(), primary_pub_key)
    
    # KDFe to derive seed from Z
    seed = _kdfe(TPM2_ALG_SHA256, z, b"DUPLICATE\x00", ephemeral_x, primary_pub_x, 256)
    
    # Compute name of object being wrapped
    tpmt_public = _build_tpmt_public_storage(parent.pub_x, parent.pub_y)
    name = _compute_name(tpmt_public)
    
    # Marshal sensitive (no inner encryption for NULL symdef)
    sensb = _marshal_tpm2b_sensitive(parent)
    
    # Outer encryption: derive key and encrypt
    # Parent uses AES-128-CFB
    outerkey = _kdfa(TPM2_ALG_SHA256, seed, b"STORAGE", name, b"", 128)
    dupsens = _aes_cfb_encrypt(outerkey, sensb)
    
    # Compute outer HMAC
    hmackey = _kdfa(TPM2_ALG_SHA256, seed, b"INTEGRITY", b"", b"", 256)
    hmac_data = _hmac_sha256(hmackey, dupsens + name)
    
    # Build duplicate: TPM2B_DIGEST(hmac) || encrypted_sensitive
    duplicate = struct.pack(">H", len(hmac_data)) + hmac_data + dupsens
    
    # Build in_sym_seed: TPM2B_ENCRYPTED_SECRET containing ephemeral point
    # For ECC, this is the marshaled TPMS_ECC_POINT
    ecc_point = struct.pack(">H", len(ephemeral_x)) + ephemeral_x
    ecc_point += struct.pack(">H", len(ephemeral_y)) + ephemeral_y
    in_sym_seed = struct.pack(">H", len(ecc_point)) + ecc_point
    
    # encryption_key is empty for NULL inner encryption
    enc_key = b""
    
    return enc_key, duplicate, in_sym_seed


# =============================================================================
# TPM Commands
# =============================================================================

def _tpm2_get_capability_handles(tpm: _TPMTransport, start_handle: int) -> list:
    """Get list of handles at or after start_handle."""
    cmd = struct.pack(">HI", TPM2_ST_NO_SESSIONS, 22)
    cmd += struct.pack(">I", TPM2_CC_GET_CAPABILITY)
    cmd += struct.pack(">I", TPM2_CAP_HANDLES)
    cmd += struct.pack(">I", start_handle)
    cmd += struct.pack(">I", 1)
    
    resp = tpm.send(cmd)
    if not _tpm_rc_success(resp):
        return []
    
    offset = 10
    offset += 1  # more_data
    offset += 4  # cap_type
    count = struct.unpack(">I", resp[offset:offset+4])[0]
    offset += 4
    
    handles = []
    for _ in range(count):
        h = struct.unpack(">I", resp[offset:offset+4])[0]
        handles.append(h)
        offset += 4
    
    return handles


def _tpm2_create_primary(tpm: _TPMTransport) -> Tuple[int, bytes, bytes]:
    """Create ECC storage primary, return (handle, pub_x, pub_y)."""
    
    auth_area = struct.pack(">I", TPM2_RS_PW)
    auth_area += struct.pack(">H", 0)
    auth_area += struct.pack("B", 0)
    auth_area += struct.pack(">H", 0)
    
    sensitive = struct.pack(">H", 0) + struct.pack(">H", 0)
    sensitive_blob = struct.pack(">H", len(sensitive)) + sensitive
    
    # Template with SENSITIVEDATAORIGIN
    template = struct.pack(">H", TPM2_ALG_ECC)
    template += struct.pack(">H", TPM2_ALG_SHA256)
    template += struct.pack(">I", TPMA_OBJECT_RESTRICTED | TPMA_OBJECT_DECRYPT | 
                           TPMA_OBJECT_USERWITHAUTH | TPMA_OBJECT_SENSITIVEDATAORIGIN)
    template += struct.pack(">H", 0)  # authPolicy
    template += struct.pack(">H", TPM2_ALG_AES)
    template += struct.pack(">H", 128)
    template += struct.pack(">H", TPM2_ALG_CFB)
    template += struct.pack(">H", TPM2_ALG_NULL)  # scheme
    template += struct.pack(">H", TPM2_ECC_NIST_P256)
    template += struct.pack(">H", TPM2_ALG_NULL)  # kdf
    template += struct.pack(">H", 0)  # empty x
    template += struct.pack(">H", 0)  # empty y
    template_blob = struct.pack(">H", len(template)) + template
    
    outside_info = struct.pack(">H", 0)
    pcr_selection = struct.pack(">I", 0)
    
    cmd_body = struct.pack(">I", TPM2_RH_OWNER)
    cmd_body += struct.pack(">I", len(auth_area)) + auth_area
    cmd_body += sensitive_blob + template_blob + outside_info + pcr_selection
    
    cmd = struct.pack(">HI", TPM2_ST_SESSIONS, 10 + len(cmd_body))
    cmd += struct.pack(">I", TPM2_CC_CREATE_PRIMARY)
    cmd += cmd_body
    
    resp = tpm.send(cmd)
    if not _tpm_rc_success(resp):
        raise TPMError(f"CreatePrimary failed: 0x{_tpm_get_rc(resp):08X}")
    
    handle = struct.unpack(">I", resp[10:14])[0]
    
    # Parse TPM2B_PUBLIC
    offset = 14 + 4  # Skip handle and paramSize
    pub_size = struct.unpack(">H", resp[offset:offset+2])[0]
    pub_area = resp[offset+2:offset+2+pub_size]
    
    # Parse to unique field
    # type(2) + nameAlg(2) + attrs(4) + authPolicy.size(2) + sym(6) + scheme(2) + curve(2) + kdf(2) = 22
    unique_offset = 22
    x_size = struct.unpack(">H", pub_area[unique_offset:unique_offset+2])[0]
    pub_x = pub_area[unique_offset+2:unique_offset+2+x_size]
    unique_offset += 2 + x_size
    y_size = struct.unpack(">H", pub_area[unique_offset:unique_offset+2])[0]
    pub_y = pub_area[unique_offset+2:unique_offset+2+y_size]
    
    return handle, pub_x.rjust(32, b'\x00'), pub_y.rjust(32, b'\x00')


def _tpm2_import(tpm: _TPMTransport, parent_handle: int, enc_key: bytes,
                 pub_blob: bytes, duplicate: bytes, in_sym_seed: bytes) -> bytes:
    """Import wrapped key, return TPM2B_PRIVATE."""
    
    auth_area = struct.pack(">I", TPM2_RS_PW)
    auth_area += struct.pack(">H", 0)
    auth_area += struct.pack("B", 0)
    auth_area += struct.pack(">H", 0)
    
    # encryptionKey (TPM2B_DATA)
    enc_key_blob = struct.pack(">H", len(enc_key)) + enc_key
    
    # duplicate (TPM2B_PRIVATE)
    duplicate_blob = struct.pack(">H", len(duplicate)) + duplicate
    
    # symmetricAlg (TPMT_SYM_DEF_OBJECT) - NULL
    sym_alg = struct.pack(">H", TPM2_ALG_NULL)
    
    cmd_body = struct.pack(">I", parent_handle)
    cmd_body += struct.pack(">I", len(auth_area)) + auth_area
    cmd_body += enc_key_blob + pub_blob + duplicate_blob + in_sym_seed + sym_alg
    
    cmd = struct.pack(">HI", TPM2_ST_SESSIONS, 10 + len(cmd_body))
    cmd += struct.pack(">I", TPM2_CC_IMPORT)
    cmd += cmd_body
    
    resp = tpm.send(cmd)
    if not _tpm_rc_success(resp):
        raise TPMError(f"Import failed: 0x{_tpm_get_rc(resp):08X}")
    
    # Parse TPM2B_PRIVATE
    offset = 14  # header + paramSize
    priv_size = struct.unpack(">H", resp[offset:offset+2])[0]
    return resp[offset:offset+2+priv_size]


def _tpm2_load(tpm: _TPMTransport, parent_handle: int, priv_blob: bytes, pub_blob: bytes) -> int:
    """Load key under parent, return handle."""
    
    auth_area = struct.pack(">I", TPM2_RS_PW)
    auth_area += struct.pack(">H", 0)
    auth_area += struct.pack("B", 0)
    auth_area += struct.pack(">H", 0)
    
    cmd_body = struct.pack(">I", parent_handle)
    cmd_body += struct.pack(">I", len(auth_area)) + auth_area
    cmd_body += priv_blob + pub_blob
    
    cmd = struct.pack(">HI", TPM2_ST_SESSIONS, 10 + len(cmd_body))
    cmd += struct.pack(">I", TPM2_CC_LOAD)
    cmd += cmd_body
    
    resp = tpm.send(cmd)
    if not _tpm_rc_success(resp):
        raise TPMError(f"Load failed: 0x{_tpm_get_rc(resp):08X}")
    
    return struct.unpack(">I", resp[10:14])[0]


def _tpm2_evict_control(tpm: _TPMTransport, object_handle: int, persistent_handle: int):
    """Make a handle persistent (or remove if already persistent)."""
    
    auth_area = struct.pack(">I", TPM2_RS_PW)
    auth_area += struct.pack(">H", 0)
    auth_area += struct.pack("B", 0)
    auth_area += struct.pack(">H", 0)
    
    cmd_body = struct.pack(">I", TPM2_RH_OWNER)
    cmd_body += struct.pack(">I", object_handle)
    cmd_body += struct.pack(">I", len(auth_area)) + auth_area
    cmd_body += struct.pack(">I", persistent_handle)
    
    cmd = struct.pack(">HI", TPM2_ST_SESSIONS, 10 + len(cmd_body))
    cmd += struct.pack(">I", TPM2_CC_EVICT_CONTROL)
    cmd += cmd_body
    
    resp = tpm.send(cmd)
    if not _tpm_rc_success(resp):
        raise TPMError(f"EvictControl failed: 0x{_tpm_get_rc(resp):08X}")


def _tpm2_flush_context(tpm: _TPMTransport, handle: int):
    """Flush a handle."""
    cmd = struct.pack(">HI", TPM2_ST_NO_SESSIONS, 14)
    cmd += struct.pack(">I", TPM2_CC_FLUSH_CONTEXT)
    cmd += struct.pack(">I", handle)
    tpm.send(cmd)


def _tpm2_create(tpm: _TPMTransport, parent_handle: int) -> Tuple[bytes, bytes]:
    """Create signing key under parent, return (priv_blob, pub_blob)."""
    
    auth_area = struct.pack(">I", TPM2_RS_PW)
    auth_area += struct.pack(">H", 0)
    auth_area += struct.pack("B", 0)
    auth_area += struct.pack(">H", 0)
    
    sensitive_create = struct.pack(">H", 0) + struct.pack(">H", 0)
    sensitive_create_blob = struct.pack(">H", len(sensitive_create)) + sensitive_create
    
    template = struct.pack(">H", TPM2_ALG_ECC)
    template += struct.pack(">H", TPM2_ALG_SHA256)
    template += struct.pack(">I", TPMA_OBJECT_SENSITIVEDATAORIGIN | TPMA_OBJECT_USERWITHAUTH | TPMA_OBJECT_SIGN)
    template += struct.pack(">H", 0)  # authPolicy
    template += struct.pack(">H", TPM2_ALG_NULL)  # symmetric
    template += struct.pack(">H", TPM2_ALG_ECDSA)
    template += struct.pack(">H", TPM2_ALG_SHA256)
    template += struct.pack(">H", TPM2_ECC_NIST_P256)
    template += struct.pack(">H", TPM2_ALG_NULL)  # kdf
    template += struct.pack(">H", 0)  # x size
    template += struct.pack(">H", 0)  # y size
    template_blob = struct.pack(">H", len(template)) + template
    
    outside_info = struct.pack(">H", 0)
    pcr_selection = struct.pack(">I", 0)
    
    cmd_body = struct.pack(">I", parent_handle)
    cmd_body += struct.pack(">I", len(auth_area)) + auth_area
    cmd_body += sensitive_create_blob + template_blob + outside_info + pcr_selection
    
    cmd = struct.pack(">HI", TPM2_ST_SESSIONS, 10 + len(cmd_body))
    cmd += struct.pack(">I", TPM2_CC_CREATE)
    cmd += cmd_body
    
    resp = tpm.send(cmd)
    if not _tpm_rc_success(resp):
        raise TPMError(f"Create failed: 0x{_tpm_get_rc(resp):08X}")
    
    offset = 10 + 4  # header + paramSize
    priv_size = struct.unpack(">H", resp[offset:offset+2])[0]
    priv_blob = resp[offset:offset+2+priv_size]
    offset += 2 + priv_size
    
    pub_size = struct.unpack(">H", resp[offset:offset+2])[0]
    pub_blob = resp[offset:offset+2+pub_size]
    
    return priv_blob, pub_blob


def _tpm2_hash(tpm: _TPMTransport, data: bytes) -> bytes:
    """Hash data with TPM, return digest."""
    
    data_blob = struct.pack(">H", len(data)) + data
    
    cmd_body = data_blob
    cmd_body += struct.pack(">H", TPM2_ALG_SHA256)
    cmd_body += struct.pack(">I", TPM2_RH_OWNER)
    
    cmd = struct.pack(">HI", TPM2_ST_NO_SESSIONS, 10 + len(cmd_body))
    cmd += struct.pack(">I", TPM2_CC_HASH)
    cmd += cmd_body
    
    resp = tpm.send(cmd)
    if not _tpm_rc_success(resp):
        raise TPMError(f"Hash failed: 0x{_tpm_get_rc(resp):08X}")
    
    offset = 10
    digest_size = struct.unpack(">H", resp[offset:offset+2])[0]
    return resp[offset+2:offset+2+digest_size]


def _tpm2_sign(tpm: _TPMTransport, key_handle: int, digest: bytes) -> Tuple[bytes, bytes]:
    """Sign digest with key, return (r, s)."""
    
    digest_blob = struct.pack(">H", len(digest)) + digest
    scheme = struct.pack(">H", TPM2_ALG_ECDSA) + struct.pack(">H", TPM2_ALG_SHA256)
    
    ticket = struct.pack(">H", 0x8024)  # TPM_ST_HASHCHECK
    ticket += struct.pack(">I", TPM2_RH_NULL)
    ticket += struct.pack(">H", 0)
    
    auth_area = struct.pack(">I", TPM2_RS_PW)
    auth_area += struct.pack(">H", 0)
    auth_area += struct.pack("B", 0)
    auth_area += struct.pack(">H", 0)
    
    cmd_body = struct.pack(">I", key_handle)
    cmd_body += struct.pack(">I", len(auth_area)) + auth_area
    cmd_body += digest_blob + scheme + ticket
    
    cmd = struct.pack(">HI", TPM2_ST_SESSIONS, 10 + len(cmd_body))
    cmd += struct.pack(">I", TPM2_CC_SIGN)
    cmd += cmd_body
    
    resp = tpm.send(cmd)
    if not _tpm_rc_success(resp):
        raise TPMError(f"Sign failed: 0x{_tpm_get_rc(resp):08X}")
    
    offset = 14
    sig_alg = struct.unpack(">H", resp[offset:offset+2])[0]
    offset += 2
    
    if sig_alg != TPM2_ALG_ECDSA:
        raise TPMError(f"Unexpected signature alg: {sig_alg}")
    
    offset += 2  # Skip hash_alg
    
    r_size = struct.unpack(">H", resp[offset:offset+2])[0]
    offset += 2
    r = resp[offset:offset+r_size]
    offset += r_size
    
    s_size = struct.unpack(">H", resp[offset:offset+2])[0]
    offset += 2
    s = resp[offset:offset+s_size]
    
    return r, s


# =============================================================================
# Credential Format
# =============================================================================

def is_our_credential(credential_id: bytes) -> bool:
    if len(credential_id) < 5:
        return False
    if credential_id[:4] != CREDENTIAL_MAGIC:
        return False
    if credential_id[4] != CREDENTIAL_VERSION:
        return False
    return True


def parse_credential(credential_id: bytes) -> Credential:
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
    return (CREDENTIAL_MAGIC + bytes([CREDENTIAL_VERSION]) +
            struct.pack('<H', len(cred.rp_sig)) + cred.rp_sig +
            struct.pack('<H', len(cred.pub_blob)) + cred.pub_blob +
            cred.priv_blob)


def _extract_pubkey_from_pub_blob(pub_blob: bytes) -> tuple:
    """Extract x, y from TPM2B_PUBLIC."""
    pub_area = pub_blob[2:]
    # type(2) + nameAlg(2) + attrs(4) + authPolicy.size(2) + sym(2) + scheme(4) + curve(2) + kdf(2) = 20
    unique_offset = 20
    x_size = struct.unpack(">H", pub_area[unique_offset:unique_offset+2])[0]
    x = pub_area[unique_offset+2:unique_offset+2+x_size].rjust(32, b'\x00')
    unique_offset += 2 + x_size
    y_size = struct.unpack(">H", pub_area[unique_offset:unique_offset+2])[0]
    y = pub_area[unique_offset+2:unique_offset+2+y_size].rjust(32, b'\x00')
    return x, y


def verify_rp_binding(pub_blob: bytes, rp_sig: bytes, claimed_rp_id: str) -> bool:
    from cryptography.exceptions import InvalidSignature
    
    try:
        x, y = _extract_pubkey_from_pub_blob(pub_blob)
        
        pub_numbers = ec.EllipticCurvePublicNumbers(
            int.from_bytes(x, 'big'),
            int.from_bytes(y, 'big'),
            ec.SECP256R1()
        )
        pubkey = pub_numbers.public_key(default_backend())
        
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
    try:
        tpm = _get_transport()
        try:
            handles = _tpm2_get_capability_handles(tpm, PARENT_HANDLE)
            return PARENT_HANDLE in handles
        finally:
            tpm.close()
    except:
        return False


def provision_seed(seed_hex: str) -> ProvisionResult:
    """Import portable parent to TPM at PARENT_HANDLE."""
    try:
        seed = bytes.fromhex(seed_hex)
    except ValueError as e:
        raise ValueError(f"Invalid hex string: {e}")
    
    if len(seed) < 32:
        raise ValueError("Seed must be at least 32 bytes (64 hex characters)")
    
    parent = derive_parent_material(seed)
    
    tpm = _get_transport()
    try:
        # Remove old key if exists
        handles = _tpm2_get_capability_handles(tpm, PARENT_HANDLE)
        if PARENT_HANDLE in handles:
            _tpm2_evict_control(tpm, PARENT_HANDLE, PARENT_HANDLE)
        
        # Create temporary primary for import
        primary_h, primary_pub_x, primary_pub_y = _tpm2_create_primary(tpm)
        
        try:
            # Wrap the sensitive data
            enc_key, duplicate, in_sym_seed = _wrap_for_import(parent, primary_pub_x, primary_pub_y)
            
            # Build public blob
            pub_blob = _build_tpm2b_public_storage(parent.pub_x, parent.pub_y)
            
            # Import
            imported_priv = _tpm2_import(tpm, primary_h, enc_key, pub_blob, duplicate, in_sym_seed)
            
            # Load imported key
            loaded_h = _tpm2_load(tpm, primary_h, imported_priv, pub_blob)
            
            # Persist at PARENT_HANDLE
            _tpm2_evict_control(tpm, loaded_h, PARENT_HANDLE)
            _tpm2_flush_context(tpm, loaded_h)
            
        finally:
            _tpm2_flush_context(tpm, primary_h)
        
        return ProvisionResult(handle=hex(PARENT_HANDLE), portable=True)
        
    except Exception as e:
        raise TPMError(f"Provisioning failed: {e}") from e
    finally:
        tpm.close()


def create_credential(rp_id: str, user_id: str = "") -> CredentialResult:
    if not is_provisioned():
        raise NotProvisionedError("Not provisioned. Call provision_seed() first.")
    
    tpm = _get_transport()
    try:
        priv_blob, pub_blob = _tpm2_create(tpm, PARENT_HANDLE)
        key_h = _tpm2_load(tpm, PARENT_HANDLE, priv_blob, pub_blob)
        
        rp_hash = hashlib.sha256(rp_id.encode()).digest()
        digest = _tpm2_hash(tpm, rp_hash)
        
        r, s = _tpm2_sign(tpm, key_h, digest)
        
        _tpm2_flush_context(tpm, key_h)
        
        rp_sig = struct.pack(">H", TPM2_ALG_SHA256)
        rp_sig += struct.pack(">H", len(r)) + r
        rp_sig += struct.pack(">H", len(s)) + s
        
        x, y = _extract_pubkey_from_pub_blob(pub_blob)
        
        cred = Credential(rp_sig, pub_blob, priv_blob)
        cred_id = build_credential(cred)
        
        return CredentialResult(
            credential_id=cred_id,
            public_key=b'\x04' + x + y,
            rp_id=rp_id
        )
        
    except NotProvisionedError:
        raise
    except Exception as e:
        raise TPMError(f"Credential creation failed: {e}") from e
    finally:
        tpm.close()


def sign_challenge(credential_id: bytes, rp_id: str, challenge: bytes) -> bytes:
    if not is_provisioned():
        raise NotProvisionedError("Not provisioned")
    
    parsed = parse_credential(credential_id)
    
    if not verify_rp_binding(parsed.pub_blob, parsed.rp_sig, rp_id):
        raise RPMismatchError("Credential was not created for this relying party")
    
    tpm = _get_transport()
    try:
        key_h = _tpm2_load(tpm, PARENT_HANDLE, parsed.priv_blob, parsed.pub_blob)
        
        digest = _tpm2_hash(tpm, challenge)
        
        r, s = _tpm2_sign(tpm, key_h, digest)
        
        _tpm2_flush_context(tpm, key_h)
        
        r_int = int.from_bytes(r, 'big')
        s_int = int.from_bytes(s, 'big')
        
        def der_int(n):
            b = n.to_bytes((n.bit_length() + 7) // 8, 'big') or b'\x00'
            return (b'\x00' + b) if b[0] & 0x80 else b
        
        r_d, s_d = der_int(r_int), der_int(s_int)
        seq = b'\x02' + bytes([len(r_d)]) + r_d + b'\x02' + bytes([len(s_d)]) + s_d
        return b'\x30' + bytes([len(seq)]) + seq
        
    except (InvalidCredentialError, RPMismatchError, NotProvisionedError):
        raise
    except Exception as e:
        raise TPMError(f"Signing failed: {e}") from e
    finally:
        tpm.close()


def get_public_key(credential_id: bytes, rp_id: str) -> bytes:
    parsed = parse_credential(credential_id)
    
    if not verify_rp_binding(parsed.pub_blob, parsed.rp_sig, rp_id):
        raise RPMismatchError("Credential was not created for this relying party")
    
    x, y = _extract_pubkey_from_pub_blob(parsed.pub_blob)
    return b'\x04' + x + y


def clear_provisioning() -> None:
    tpm = _get_transport()
    try:
        handles = _tpm2_get_capability_handles(tpm, PARENT_HANDLE)
        if PARENT_HANDLE in handles:
            _tpm2_evict_control(tpm, PARENT_HANDLE, PARENT_HANDLE)
    except Exception as e:
        raise TPMError(f"Failed to clear provisioning: {e}") from e
    finally:
        tpm.close()
