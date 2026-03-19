#!/usr/bin/env python3
"""
CLI for WebAuthn TPM Portable Credentials

Usage:
    webauthn_cli.py [--backend=BACKEND] <command> [args]

Commands:
    status                                      Check provisioning status
    provision <seed_hex>                        Provision with hex seed
    provision --generate                        Provision with random seed
    create <rp_id>                              Create credential for relying party
    sign <credential_id> <rp_id> <challenge>    Sign a challenge
    verify <cred_id> <rp_id> <challenge> <sig>  Verify signature
    clear                                       Clear provisioning
    test [--export FILE] [--import FILE]        Run test cycle

Backends:
    tpm       Cross-platform TPM (Windows TBS / Linux /dev/tpmrm0)
    linux     Linux TPM via tpm2-pytss (requires tpm2-tss)
    soft      Pure software (no TPM required)

Examples:
    webauthn_cli.py status
    webauthn_cli.py -b soft test
    webauthn_cli.py -b tpm provision --generate
    webauthn_cli.py -b linux test
    webauthn_cli.py test --export params.json
    webauthn_cli.py -b soft test --import params.json

Environment:
    WEBAUTHN_BACKEND    Set default backend (tpm/linux/soft)
"""

import sys
import os
import json
import argparse

# Backend module (set by select_backend)
tpm = None


def select_backend(name: str = None):
    """Select and load the appropriate backend."""
    global tpm
    
    if name is None:
        name = os.environ.get("WEBAUTHN_BACKEND", "tpm")
    
    if name == "tpm":
        import webauthn_tpm_portable as backend
    elif name == "linux":
        import webauthn_tpm_linux as backend
    elif name == "soft":
        import webauthn_soft as backend
    else:
        print(f"Unknown backend: {name}")
        print("Available: tpm, linux, soft")
        sys.exit(1)
    
    tpm = backend
    return name


def cmd_status(args):
    """Check provisioning status."""
    print(f"Backend: {args.backend_name}")
    
    if tpm.is_provisioned():
        print("✓ Provisioned")
    else:
        print("✗ Not provisioned")
        print("  Run: webauthn_cli.py provision --generate")
    return 0


def cmd_provision(args):
    """Provision with a seed."""
    if args.generate:
        seed = os.urandom(32)
        seed_hex = seed.hex()
        print(f"Generated seed (SAVE THIS!):\n{seed_hex}\n")
    else:
        seed_hex = args.seed
    
    if not seed_hex:
        print("Error: Provide seed or use --generate")
        return 1
    
    print(f"Provisioning ({args.backend_name})...")
    
    try:
        result = tpm.provision_seed(seed_hex)
        print(f"✓ Success!")
        print(f"  Handle: {result.handle}")
        print(f"  Portable: {result.portable}")
        if not result.portable:
            print(f"  Warning: Fallback mode. Credentials only work on THIS device.")
        return 0
    except ValueError as e:
        print(f"✗ Invalid input: {e}")
        return 1
    except tpm.TPMError as e:
        print(f"✗ Failed: {e}")
        return 1


def cmd_create(args):
    """Create a credential for a relying party."""
    print(f"Creating credential for {args.rp_id}...")
    
    try:
        result = tpm.create_credential(args.rp_id, args.user_id or "")
        print(f"✓ Created!")
        print(f"  Credential ID ({len(result.credential_id)} bytes):")
        print(f"  {result.credential_id.hex()}")
        print(f"\n  Public Key:")
        print(f"  {result.public_key.hex()}")
        return 0
    except tpm.NotProvisionedError as e:
        print(f"✗ {e}")
        return 1
    except tpm.TPMError as e:
        print(f"✗ Failed: {e}")
        return 1


def cmd_sign(args):
    """Sign a challenge with a credential."""
    print("Signing challenge...")
    
    try:
        credential_id = bytes.fromhex(args.credential_id)
        challenge = args.challenge.encode('utf-8')
        
        signature = tpm.sign_challenge(credential_id, args.rp_id, challenge)
        print(f"✓ Signed!")
        print(f"  Signature: {signature.hex()}")
        return 0
    except tpm.NotProvisionedError as e:
        print(f"✗ {e}")
        return 1
    except tpm.InvalidCredentialError as e:
        print(f"✗ {e}")
        return 1
    except tpm.RPMismatchError as e:
        print(f"✗ {e}")
        return 1
    except tpm.TPMError as e:
        print(f"✗ Failed: {e}")
        return 1
    except ValueError as e:
        print(f"✗ Invalid input: {e}")
        return 1


def cmd_verify(args):
    """Verify a signature (uses cryptography library, not TPM)."""
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.backends import default_backend
    
    try:
        credential_id = bytes.fromhex(args.credential_id)
        pub_bytes = tpm.get_public_key(credential_id, args.rp_id)
    except tpm.InvalidCredentialError as e:
        print(f"✗ {e}")
        return 1
    except tpm.RPMismatchError as e:
        print(f"✗ {e}")
        return 1
    
    if pub_bytes[0] != 0x04:
        print("✗ Invalid public key format")
        return 1
    
    x = int.from_bytes(pub_bytes[1:33], 'big')
    y = int.from_bytes(pub_bytes[33:65], 'big')
    
    pub_key = ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1()).public_key(default_backend())
    
    challenge = args.challenge.encode('utf-8')
    signature = bytes.fromhex(args.signature)
    
    try:
        pub_key.verify(signature, challenge, ec.ECDSA(hashes.SHA256()))
        print("✓ Signature valid!")
        return 0
    except Exception as e:
        print(f"✗ Signature invalid: {e}")
        return 1


def cmd_clear(args):
    """Clear provisioning."""
    print("Clearing provisioning...")
    
    try:
        tpm.clear_provisioning()
        print("✓ Cleared")
        return 0
    except tpm.TPMError as e:
        print(f"✗ Failed: {e}")
        return 1


def cmd_test(args):
    """Run a full test cycle."""
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.backends import default_backend
    
    print("=" * 60)
    print(f"WebAuthn Portable Credentials - Test ({args.backend_name})")
    print("=" * 60)
    
    if args.import_file:
        print(f"\nImporting params from {args.import_file}...")
        with open(args.import_file, 'r') as f:
            params = json.load(f)
        seed = params["seed"]
        rp_id = params["rp_id"]
        cred_id = bytes.fromhex(params["credential_id"])
        pub_key = bytes.fromhex(params["public_key"])
        challenge = bytes.fromhex(params["challenge"])
        expected_signature = params.get("signature")
        source_backend = params.get("backend", "unknown")
        
        print(f"   Source backend: {source_backend}")
        print(f"   Seed: {seed[:32]}...")
        print(f"   RP ID: {rp_id}")
        print(f"   Credential: {cred_id.hex()[:32]}...")
        
        print(f"\n1. Provisioning with imported seed ({args.backend_name})...")
        try:
            result = tpm.provision_seed(seed)
            print(f"   ✓ Provisioned (portable: {result.portable})")
        except tpm.TPMError as e:
            print(f"   ✗ Failed: {e}")
            return 1
        
        print(f"\n2. Signing imported challenge...")
        try:
            signature = tpm.sign_challenge(cred_id, rp_id, challenge)
            print(f"   ✓ Signed: {signature.hex()[:32]}...")
        except tpm.TPMError as e:
            print(f"   ✗ Failed: {e}")
            return 1
        
        print("\n3. Verifying signature...")
        x = int.from_bytes(pub_key[1:33], 'big')
        y = int.from_bytes(pub_key[33:65], 'big')
        key = ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1()).public_key(default_backend())
        
        try:
            key.verify(signature, challenge, ec.ECDSA(hashes.SHA256()))
            print("   ✓ Signature valid!")
        except Exception as e:
            print(f"   ✗ Verification failed: {e}")
            return 1
        
        if expected_signature:
            if signature.hex() == expected_signature:
                print("   ⚠ Same signature (deterministic or same nonce)")
            else:
                print("   ✓ Different signature (expected - ECDSA is non-deterministic)")
        
        print("\n" + "=" * 60)
        print(f"✓ Cross-backend test passed! ({source_backend} → {args.backend_name})")
        print("=" * 60)
        return 0
    
    # Normal test: generate fresh seed
    seed = os.urandom(32)
    print(f"\n1. Generated seed: {seed.hex()[:32]}...")
    
    print(f"\n2. Provisioning ({args.backend_name})...")
    try:
        result = tpm.provision_seed(seed.hex())
        print(f"   ✓ Provisioned (portable: {result.portable})")
    except tpm.TPMError as e:
        print(f"   ✗ Failed: {e}")
        return 1
    
    rp_id = "test.example.com"
    print(f"\n3. Creating credential for {rp_id}...")
    try:
        cred_result = tpm.create_credential(rp_id)
        cred_id = cred_result.credential_id
        pub_key = cred_result.public_key
        print(f"   ✓ Created ({len(cred_id)} bytes)")
        print(f"   Public: {pub_key.hex()[:32]}...")
    except tpm.TPMError as e:
        print(f"   ✗ Failed: {e}")
        return 1
    
    challenge = os.urandom(32)
    print(f"\n4. Signing challenge: {challenge.hex()[:32]}...")
    try:
        signature = tpm.sign_challenge(cred_id, rp_id, challenge)
        print(f"   ✓ Signed: {signature.hex()[:32]}...")
    except tpm.TPMError as e:
        print(f"   ✗ Failed: {e}")
        return 1
    
    print("\n5. Verifying signature...")
    x = int.from_bytes(pub_key[1:33], 'big')
    y = int.from_bytes(pub_key[33:65], 'big')
    key = ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1()).public_key(default_backend())
    
    try:
        key.verify(signature, challenge, ec.ECDSA(hashes.SHA256()))
        print("   ✓ Signature valid!")
    except Exception as e:
        print(f"   ✗ Verification failed: {e}")
        return 1
    
    if args.export:
        params = {
            "backend": args.backend_name,
            "seed": seed.hex(),
            "rp_id": rp_id,
            "credential_id": cred_id.hex(),
            "public_key": pub_key.hex(),
            "challenge": challenge.hex(),
            "signature": signature.hex()
        }
        with open(args.export, 'w') as f:
            json.dump(params, f, indent=2)
        print(f"\n6. Exported params to {args.export}")
        print("   Test with another backend:")
        print(f"   python webauthn_cli.py -b soft test --import {args.export}")
    
    print("\n" + "=" * 60)
    print("✓ All tests passed!")
    print("=" * 60)
    
    return 0


def main():
    parser = argparse.ArgumentParser(
        description="WebAuthn Portable Credentials CLI",
        formatter_class=argparse.RawDescriptionHelpFormatter
    )
    
    parser.add_argument(
        "--backend", "-b",
        choices=["tpm", "linux", "soft"],
        default="tpm",
        help="Backend to use (default: tpm)"
    )
    
    subparsers = parser.add_subparsers(dest="command", required=True)
    
    subparsers.add_parser("status", help="Check provisioning status")
    
    p = subparsers.add_parser("provision", help="Provision with seed")
    p.add_argument("seed", nargs="?", help="Seed in hex (64+ chars)")
    p.add_argument("--generate", "-g", action="store_true", help="Generate random seed")
    
    p = subparsers.add_parser("create", help="Create credential")
    p.add_argument("rp_id", help="Relying party ID (domain)")
    p.add_argument("--user-id", "-u", help="User ID")
    
    p = subparsers.add_parser("sign", help="Sign challenge")
    p.add_argument("credential_id", help="Credential ID (hex)")
    p.add_argument("rp_id", help="Relying party ID")
    p.add_argument("challenge", help="Challenge (text, will be UTF-8 encoded)")
    
    p = subparsers.add_parser("verify", help="Verify signature")
    p.add_argument("credential_id", help="Credential ID (hex)")
    p.add_argument("rp_id", help="Relying party ID")
    p.add_argument("challenge", help="Challenge (text)")
    p.add_argument("signature", help="Signature (hex)")
    
    subparsers.add_parser("clear", help="Clear provisioning")
    
    p = subparsers.add_parser("test", help="Run full test cycle")
    p.add_argument("--export", "-e", metavar="FILE", help="Export test params to JSON")
    p.add_argument("--import", "-i", dest="import_file", metavar="FILE", 
                   help="Import and validate params from JSON")
    
    args = parser.parse_args()
    
    # Select backend
    args.backend_name = select_backend(args.backend)
    
    commands = {
        "status": cmd_status,
        "provision": cmd_provision,
        "create": cmd_create,
        "sign": cmd_sign,
        "verify": cmd_verify,
        "clear": cmd_clear,
        "test": cmd_test,
    }
    
    return commands[args.command](args)


if __name__ == "__main__":
    sys.exit(main())
