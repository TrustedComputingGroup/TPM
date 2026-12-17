
#if CC_SignSequenceComplete  // Command must be enabled

#  ifndef _TPM_INCLUDE_PRIVATE_PROTOTYPES_SIGNSEQUENCECOMPLETE_FP_H_
#    define _TPM_INCLUDE_PRIVATE_PROTOTYPES_SIGNSEQUENCECOMPLETE_FP_H_

// Input/output structure definitions

typedef struct
{
    TPMI_DH_OBJECT    sequenceHandle;
    TPMI_DH_OBJECT    keyHandle;
    TPM2B_MAX_BUFFER  buffer;
} SignSequenceComplete_In;

typedef struct
{
    TPMT_SIGNATURE    signature;
} SignSequenceComplete_Out;

// Response code modifiers
#    define RC_SignSequenceComplete_sequenceHandle (TPM_RC_H + TPM_RC_1)
#    define RC_SignSequenceComplete_keyHandle      (TPM_RC_H + TPM_RC_2)
#    define RC_SignSequenceComplete_buffer         (TPM_RC_P + TPM_RC_1)

// Function prototype
TPM_RC
TPM2_SignSequenceComplete(SignSequenceComplete_In* in, SignSequenceComplete_Out* out);
#  endif  // _TPM_INCLUDE_PRIVATE_PROTOTYPES_SIGNSEQUENCECOMPLETE_FP_H_
#endif    // CC_SignSequenceComplete
