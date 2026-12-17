#include "Tpm.h"
#include "Decapsulate_fp.h"

#if CC_Decapsulate  // Conditional expansion of this file

/*(See part 3 specification)
// perform the private-key operation in a Key Encapsulation Mechanism (KEM).
*/
//  Return Type: TPM_RC
//      TPM_RC_KEY                'keyHandle' does not reference an KEM key
//      TPM_RC_ATTRIBUTES          key referenced by 'keyHandle' is restricted
//                                 or not a decryption key.
TPM_RC
TPM2_Decapsulate(Decapsulate_In*  in,  // IN: input parameter list
                 Decapsulate_Out* out  // OUT: output parameter list
)
{
    OBJECT* key = HandleToObject(in->keyHandle);
    pAssert(key != NULL);

    // Parameter validation
    // Classical KEM keys are not yet suypported.
    if(key->publicArea.type != TPM_ALG_MLKEM)
    {
        return TPM_RCS_KEY + RC_Decapsulate_keyHandle;
    }

    // Must be the correct type of key with correct attributes.
    if(IS_ATTRIBUTE(key->publicArea.objectAttributes, TPMA_OBJECT, restricted)
        || !IS_ATTRIBUTE(key->publicArea.objectAttributes, TPMA_OBJECT, decrypt))
    {
        return TPM_RCS_ATTRIBUTES + RC_Decapsulate_keyHandle;
    }

    // Command output
    return CryptoKem_Decapsulate(key, &in->ciphertext, &out->sharedSecret);
}

#endif  // CC_Decapsulate
