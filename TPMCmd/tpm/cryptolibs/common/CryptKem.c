//** Description
//
// This file contains implementation of cryptographic functions related to
// Key Encapsulation Mechanisms (KEM).
//

//** Includes
#include "Tpm.h"
#include "CryptoMlkem_Interface.h"

TPM_RC
CryptoKem_Encapsulate(OBJECT *key,                      // IN: KEM key object
                      TPM2B_KEM_CIPHERTEXT *ciphertext, // OUT: ciphertext
                      TPM2B_SHARED_SECRET *sharedSecret // OUT: shared secret
)
{
#if ALG_MLKEM
    if(key->publicArea.type == TPM_ALG_MLKEM)
    {
        return CryptoMlkem_Encapsulate(
            key->publicArea.parameters.mlkemDetail.parameterSet,
            &key->publicArea.unique.mlkem,
            NULL,
            ciphertext,
            sharedSecret);
    }
#else
    NOT_REFERENCED(key);
    NOT_REFERENCED(ciphertext);
    NOT_REFERENCED(sharedSecret);
#endif  // ALG_MLKEM

    // Not a supported KEM type
    return TPM_RC_TYPE;
}

TPM_RC
CryptoKem_Decapsulate(OBJECT *key,                      // IN: KEM key object
                      TPM2B_KEM_CIPHERTEXT *ciphertext, // IN: ciphertext
                      TPM2B_SHARED_SECRET *sharedSecret // OUT: shared secret
)
{
#if ALG_MLKEM
    if(key->publicArea.type == TPM_ALG_MLKEM)
    {
        return CryptoMlkem_Decapsulate(
            key->publicArea.parameters.mlkemDetail.parameterSet,
            &key->sensitive.sensitive.mlkem,
            ciphertext,
            sharedSecret);
    }
#else
    NOT_REFERENCED(key);
    NOT_REFERENCED(ciphertext);
    NOT_REFERENCED(sharedSecret);
#endif  // ALG_MLKEM

    // Not a supported KEM type
    return TPM_RC_TYPE;
}
