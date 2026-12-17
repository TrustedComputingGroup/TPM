
#if CC_VerifySequenceComplete  // Command must be enabled

#  ifndef _TPM_INCLUDE_PRIVATE_PROTOTYPES_VERIFYSEQUENCECOMPLETE_FP_H_
#    define _TPM_INCLUDE_PRIVATE_PROTOTYPES_VERIFYSEQUENCECOMPLETE_FP_H_

// Input/output structure definitions

typedef struct
{
    TPMI_DH_OBJECT    sequenceHandle;
    TPMI_DH_OBJECT    keyHandle;
    TPMT_SIGNATURE    signature;
} VerifySequenceComplete_In;

typedef struct
{
   TPMT_TK_VERIFIED   validation;
} VerifySequenceComplete_Out;

// Response code modifiers
#    define RC_VerifySequenceComplete_sequenceHandle (TPM_RC_H + TPM_RC_1)
#    define RC_VerifySequenceComplete_keyHandle      (TPM_RC_H + TPM_RC_2)
#    define RC_VerifySequenceComplete_signature      (TPM_RC_P + TPM_RC_1)

// Function prototype
TPM_RC
TPM2_VerifySequenceComplete(VerifySequenceComplete_In* in, VerifySequenceComplete_Out* out);

#  endif  // _TPM_INCLUDE_PRIVATE_PROTOTYPES_VERIFYSEQUENCECOMPLETE_FP_H_
#endif    // CC_VerifySequenceComplete
