
#if CC_SignSequenceStart  // Command must be enabled

#  ifndef _TPM_INCLUDE_PRIVATE_PROTOTYPES_SIGNSEQUENCESTART_FP_H_
#    define _TPM_INCLUDE_PRIVATE_PROTOTYPES_SIGNSEQUENCESTART_FP_H_

// Input/output structure definitions

typedef struct
{
    TPMI_DH_OBJECT      keyHandle;
    TPM2B_AUTH          auth;
    TPM2B_SIGNATURE_CTX context;
} SignSequenceStart_In;

typedef struct
{
    TPMI_DH_OBJECT      sequenceHandle;
} SignSequenceStart_Out;

// Response code modifiers
#    define RC_SignSequenceStart_keyHandle  (TPM_RC_H + TPM_RC_1)
#    define RC_SignSequenceStart_auth       (TPM_RC_P + TPM_RC_1)
#    define RC_SignSequenceStart_context    (TPM_RC_P + TPM_RC_2)

// Function prototype
TPM_RC
TPM2_SignSequenceStart(SignSequenceStart_In* in, SignSequenceStart_Out* out);

#  endif  // _TPM_INCLUDE_PRIVATE_PROTOTYPES_SIGNSEQUENCESTART_FP_H_
#endif    // CC_SignSequenceStart
