
#if CC_Decapsulate  // Command must be enabled

#  ifndef _TPM_INCLUDE_PRIVATE_PROTOTYPES_DECAPSULATE_FP_H_
#    define _TPM_INCLUDE_PRIVATE_PROTOTYPES_DECAPSULATE_FP_H_

// Input/output structure definitions

typedef struct
{
    TPMI_DH_OBJECT keyHandle;
    TPM2B_KEM_CIPHERTEXT ciphertext;
} Decapsulate_In;

typedef struct
{
    TPM2B_SHARED_SECRET sharedSecret;
} Decapsulate_Out;

// Response code modifiers
#    define RC_Decapsulate_keyHandle   (TPM_RC_H + TPM_RC_1)
#    define RC_Decapsulate_ciphertext  (TPM_RC_P + TPM_RC_1)

// Function prototype
TPM_RC
TPM2_Decapsulate(Decapsulate_In* in, Decapsulate_Out* out);

#  endif  // _TPM_INCLUDE_PRIVATE_PROTOTYPES_DECAPSULATE_FP_H_
#endif    // CC_Decapsulate
