from tpm2_pytss import ESAPI
from tpm2_pytss.types import (
    TPM2B_PUBLIC, TPM2B_PRIVATE, TPM2B_DATA, TPMT_SYM_DEF_OBJECT,
    TPM2B_SENSITIVE_CREATE, TPMT_PUBLIC, TPMU_PUBLIC_PARMS,
    TPMS_ECC_PARMS, TPMT_ECC_SCHEME, TPMS_SCHEME_HASH, TPMT_KDF_SCHEME,
    TPMU_PUBLIC_ID, TPMS_ECC_POINT, TPM2B_ECC_PARAMETER, TPMU_ASYM_SCHEME
)
from tpm2_pytss.constants import TPM2_ALG, TPM2_ECC, TPMA_OBJECT, ESYS_TR

with ESAPI() as ectx:
    # Your parent
    parent_h = ectx.tr_from_tpmpublic(0x81000102)

    # Explicit signing key template (matching your credential template)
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

    # Create key
    priv, pub, _, _, _ = ectx.create(parent_h, TPM2B_SENSITIVE_CREATE(), template)
    print("Created key")

    # Load it
    key_h = ectx.load(parent_h, priv, pub)
    print("Loaded key")

    # Create new parent
    new_parent_h, _, _, _, _ = ectx.create_primary(
        TPM2B_SENSITIVE_CREATE(), "ecc256:aes128cfb", ESYS_TR.OWNER)

    # Try duplicate
    try:
        sym_def = TPMT_SYM_DEF_OBJECT(algorithm=TPM2_ALG.NULL)
        enc_key, duplicate, out_sym_seed = ectx.duplicate(
            key_h, new_parent_h, TPM2B_DATA(), sym_def,
            session1=ESYS_TR.PASSWORD)
        print("DUPLICATE SUCCEEDED!")
    except Exception as e:
        print(f"Duplicate failed: {e}")
