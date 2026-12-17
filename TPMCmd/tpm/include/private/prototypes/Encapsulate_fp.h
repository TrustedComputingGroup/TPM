
#if CC_Encapsulate  // Command must be enabled

#  ifndef _TPM_INCLUDE_PRIVATE_PROTOTYPES_ENCAPSULATE_FP_H_
#    define _TPM_INCLUDE_PRIVATE_PROTOTYPES_ENCAPSULATE_FP_H_

// Input/output structure definitions

typedef struct
{
    TPMI_DH_OBJECT keyHandle;
} Encapsulate_In;

typedef struct
{
    TPM2B_SHARED_SECRET sharedSecret;
    TPM2B_KEM_CIPHERTEXT ciphertext;
} Encapsulate_Out;

// Response code modifiers
#    define RC_Encapsulate_keyHandle   (TPM_RC_H + TPM_RC_1)
#    define RC_Encapsulate_ciphertext  (TPM_RC_P + TPM_RC_1)

// Function prototype
TPM_RC
TPM2_Encapsulate(Encapsulate_In* in, Encapsulate_Out* out);

#  endif  // _TPM_INCLUDE_PRIVATE_PROTOTYPES_ENCAPSULATE_FP_H_
#endif    // CC_Encapsulate
