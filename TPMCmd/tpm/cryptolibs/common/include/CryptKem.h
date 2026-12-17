#ifndef _CRYPTOLIBS_COMMON_CRYPTKEM_H_
#define _CRYPTOLIBS_COMMON_CRYPTKEM_H_

//*** CryptoKem_Encapsulate()
// This function performs the public-key operation in a Key Encapsulation
// Mechanism (KEM).
//
// This function is used by TPM2_Encapsulate().
//  Return Type: TPM_RC
//      TPM_RC_TYPE               'key' object is not a supported KEM type
//
TPM_RC
CryptoKem_Encapsulate(OBJECT *key,                      // IN: KEM key object
                      TPM2B_KEM_CIPHERTEXT *ciphertext, // OUT: ciphertext
                      TPM2B_SHARED_SECRET *sharedSecret // OUT: shared secret
);

//*** CryptoKem_Decapsulate()
// This function performs the private-key operation in a Key Encapsulation
// Mechanism (KEM).
//
// This function is used by TPM2_Decapsulate().
//  Return Type: TPM_RC
//      TPM_RC_TYPE               'key' object is not a supported KEM type
//
TPM_RC
CryptoKem_Decapsulate(OBJECT *key,                      // IN: KEM key object
                      TPM2B_KEM_CIPHERTEXT *ciphertext, // IN: ciphertext
                      TPM2B_SHARED_SECRET *sharedSecret // OUT: shared secret
);

#endif  // _CRYPTOLIBS_COMMON_CRYPTKEM_H_
