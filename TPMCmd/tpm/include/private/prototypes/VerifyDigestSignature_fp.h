
#if CC_VerifyDigestSignature  // Command must be enabled

#  ifndef _TPM_INCLUDE_PRIVATE_PROTOTYPES_VERIFYDIGESTSIGNATURE_FP_H_
#    define _TPM_INCLUDE_PRIVATE_PROTOTYPES_VERIFYDIGESTSIGNATURE_FP_H_

// Input/output structure definitions

typedef struct
{
    TPMI_DH_OBJECT      keyHandle;
    TPM2B_SIGNATURE_CTX context;
    TPM2B_DIGEST        digest;
    TPMT_SIGNATURE      signature;
} VerifyDigestSignature_In;

typedef struct
{
    TPMT_TK_VERIFIED    validation;
} VerifyDigestSignature_Out;

// Response code modifiers
#    define RC_VerifyDigestSignature_keyHandle (TPM_RC_H + TPM_RC_1)
#    define RC_VerifyDigestSignature_context   (TPM_RC_P + TPM_RC_1)
#    define RC_VerifyDigestSignature_digest    (TPM_RC_P + TPM_RC_2)
#    define RC_VerifyDigestSignature_signature (TPM_RC_P + TPM_RC_3)

// Function prototype
TPM_RC
TPM2_VerifyDigestSignature(VerifyDigestSignature_In* in, VerifyDigestSignature_Out* out);

#  endif  // _TPM_INCLUDE_PRIVATE_PROTOTYPES_VERIFYSIGNATURE_FP_H_
#endif    // CC_VerifySignature
