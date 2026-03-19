#!/usr/bin/env python3
"""Native messaging host - bridges browser extension to TPM backend."""

import sys
import json
import struct
import os
import traceback

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import webauthn_tpm_portable as tpm


def read_message():
    raw_length = sys.stdin.buffer.read(4)
    if not raw_length:
        return None
    length = struct.unpack('@I', raw_length)[0]
    return json.loads(sys.stdin.buffer.read(length).decode('utf-8'))


def send_message(message):
    encoded = json.dumps(message).encode('utf-8')
    sys.stdout.buffer.write(struct.pack('@I', len(encoded)))
    sys.stdout.buffer.write(encoded)
    sys.stdout.buffer.flush()


def handle_check_status():
    provisioned = tpm.is_provisioned()
    return {"success": True, "provisioned": provisioned}


def handle_provision_seed(seed):
    result = tpm.provision_seed(seed)
    response = {
        "success": True,
        "handle": result.handle,
        "portable": result.portable
    }
    if not result.portable:
        response["warning"] = "Fallback mode. Credentials will only work on THIS device."
    return response


def handle_create_credential(rp_id, user_id):
    result = tpm.create_credential(rp_id, user_id)
    return {
        "success": True,
        "credential_id": result.credential_id.hex(),
        "public_key": result.public_key.hex(),
        "rp_id": result.rp_id,
        "size": len(result.credential_id)
    }


def handle_sign_challenge(credential_id_hex, rp_id, challenge):
    credential_id = bytes.fromhex(credential_id_hex)
    signature = tpm.sign_challenge(credential_id, rp_id, challenge)
    return {"success": True, "signature": signature.hex()}


def handle_get_public_key(credential_id_hex, rp_id):
    credential_id = bytes.fromhex(credential_id_hex)
    public_key = tpm.get_public_key(credential_id, rp_id)
    return {"success": True, "public_key": public_key.hex()}


def handle_clear_provisioning():
    tpm.clear_provisioning()
    return {"success": True}


def handle_is_our_credential(credential_id_hex):
    try:
        credential_id = bytes.fromhex(credential_id_hex)
        is_ours = tpm.is_our_credential(credential_id)
        return {"success": True, "is_ours": is_ours}
    except:
        return {"success": True, "is_ours": False}


def handle_message(msg):
    action = msg.get("action")

    try:
        if action == "check_status":
            return handle_check_status()
        
        elif action == "provision_seed":
            return handle_provision_seed(msg.get("seed", ""))
        
        elif action == "create_credential":
            return handle_create_credential(
                msg.get("rp_id", ""),
                msg.get("user_id", "")
            )
        
        elif action == "sign_challenge":
            return handle_sign_challenge(
                msg.get("credential_id", ""),
                msg.get("rp_id", ""),
                bytes.fromhex(msg.get("challenge", ""))
            )
        
        elif action == "get_public_key":
            return handle_get_public_key(
                msg.get("credential_id", ""),
                msg.get("rp_id", "")
            )
        
        elif action == "clear_provisioning":
            return handle_clear_provisioning()
        
        elif action == "is_our_credential":
            return handle_is_our_credential(msg.get("credential_id", ""))
        
        else:
            return {"success": False, "error": f"Unknown action: {action}"}
    
    except tpm.NotProvisionedError as e:
        return {"success": False, "error": str(e), "code": "not_provisioned"}
    
    except tpm.InvalidCredentialError as e:
        return {"success": False, "error": str(e), "code": "invalid_credential"}
    
    except tpm.RPMismatchError as e:
        return {"success": False, "error": str(e), "code": "rp_mismatch"}
    
    except tpm.DependencyError as e:
        return {"success": False, "error": str(e), "code": "dependency_error"}
    
    except tpm.TPMError as e:
        return {"success": False, "error": str(e), "code": "tpm_error"}
    
    except ValueError as e:
        return {"success": False, "error": str(e), "code": "invalid_input"}
    
    except Exception as e:
        return {
            "success": False,
            "error": str(e),
            "code": "unexpected_error",
            "trace": traceback.format_exc()
        }


if __name__ == "__main__":
    while True:
        msg = read_message()
        if msg is None:
            break
        send_message(handle_message(msg))
