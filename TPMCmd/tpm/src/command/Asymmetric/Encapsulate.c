#include "Tpm.h"
#include "Encapsulate_fp.h"

#if CC_Encapsulate  // Conditional expansion of this file

/*(See part 3 specification)
// perform the public-key operation in a Key Encapsulation Mechanism (KEM).
*/
//  Return Type: TPM_RC
//      TPM_RC_KEY                  'keyHandle' does not reference a KEM key
TPM_RC
TPM2_Encapsulate(Encapsulate_In*  in,  // IN: input parameter list
                 Encapsulate_Out* out  // OUT: output parameter list
)
{
    OBJECT* key = HandleToObject(in->keyHandle);
    pAssert_RC(key != NULL);
    
    // Parameter validation
    // Classical KEM keys are not yet suypported.
    if(key->publicArea.type != TPM_ALG_MLKEM)
    {
        return TPM_RCS_KEY + RC_Encapsulate_keyHandle;
    }

    // Command Output
    return CryptoKem_Encapsulate(key, &out->ciphertext, &out->sharedSecret);
}

#endif  // CC_Encapsulate
