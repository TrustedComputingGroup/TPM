
#if CC_VerifySequenceStart  // Command must be enabled

#  ifndef _TPM_INCLUDE_PRIVATE_PROTOTYPES_VERIFYSEQUENCESTART_FP_H_
#    define _TPM_INCLUDE_PRIVATE_PROTOTYPES_VERIFYSEQUENCESTART_FP_H_

// Input/output structure definitions

typedef struct
{
    TPMI_DH_OBJECT       keyHandle;
    TPM2B_AUTH           auth;
    TPM2B_SIGNATURE_HINT hint;
    TPM2B_SIGNATURE_CTX  context;
} VerifySequenceStart_In;

typedef struct
{
    TPMI_DH_OBJECT       sequenceHandle;
} VerifySequenceStart_Out;

// Response code modifiers
#    define RC_VerifySequenceStart_keyHandle  (TPM_RC_H + TPM_RC_1)
#    define RC_VerifySequenceStart_auth       (TPM_RC_P + TPM_RC_1)
#    define RC_VerifySequenceStart_hint       (TPM_RC_P + TPM_RC_2)
#    define RC_VerifySequenceStart_context    (TPM_RC_P + TPM_RC_3)

// Function prototype
TPM_RC
TPM2_VerifySequenceStart(VerifySequenceStart_In* in, VerifySequenceStart_Out* out);
#  endif  // _TPM_INCLUDE_PRIVATE_PROTOTYPES_VERIFYSEQUENCESTART_FP_H_
#endif    // CC_VerifySequenceStart
