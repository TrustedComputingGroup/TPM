
#if CC_SignDigest  // Command must be enabled

#  ifndef _TPM_INCLUDE_PRIVATE_PROTOTYPES_SIGNDIGEST_FP_H_
#    define _TPM_INCLUDE_PRIVATE_PROTOTYPES_SIGNDIGEST_FP_H_

// Input/output structure definitions

typedef struct
{
    TPMI_DH_OBJECT      keyHandle;
    TPM2B_SIGNATURE_CTX context;
    TPM2B_DIGEST        digest;
    TPMT_TK_HASHCHECK   validation;
} SignDigest_In;

typedef struct
{
    TPMT_SIGNATURE      signature;
} SignDigest_Out;

// Response code modifiers
#    define RC_SignDigest_keyHandle  (TPM_RC_H + TPM_RC_1)
#    define RC_SignDigest_context    (TPM_RC_P + TPM_RC_1)
#    define RC_SignDigest_digest     (TPM_RC_P + TPM_RC_2)
#    define RC_SignDigest_validation (TPM_RC_P + TPM_RC_3)

// Function prototype
TPM_RC
TPM2_SignDigest(SignDigest_In* in, SignDigest_Out* out);

#  endif  // _TPM_INCLUDE_PRIVATE_PROTOTYPES_SIGNDIGEST_FP_H_
#endif    // CC_SignDigest
