//** Introduction
//
// This file contains implementation of cryptographic functions related to
// digital signatures.
//

//** Includes
#include "Tpm.h"
#include "Marshal.h"
#include "CryptoUtil.h"

//****************************************************************************/
//**     Hash/HMAC Functions
//****************************************************************************/

//*** CryptHmacSign()
// Sign a digest using an HMAC key. This is an HMAC of a digest, not an HMAC of
// a message.
//  Return Type: TPM_RC
//      TPM_RC_HASH         not a valid hash
static TPM_RC CryptHmacSign(TPMT_SIGNATURE* signature,  // OUT: signature
                            OBJECT*         signKey,    // IN: HMAC key sign the hash
                            TPM2B_DIGEST*   hashData    // IN: hash to be signed
)
{
    HMAC_STATE hmacState;
    UINT32     digestSize;

    if(signature->sigAlg == TPM_ALG_HMAC)
    {
        digestSize = CryptoCommon_HmacStart2B(&hmacState,
                                              signature->signature.hmac.hashAlg,
                                              &signKey->sensitive.sensitive.bits.b);
        CryptoCommon_DigestUpdate2B(&hmacState.hashState, &hashData->b);
        CryptoHash_HmacEnd(
            &hmacState, digestSize, (BYTE*)&signature->signature.hmac.digest);
        return TPM_RC_SUCCESS;
    }
    return TPM_RC_SCHEME;
}

//*** CryptHMACVerifySignature()
// This function will verify a signature signed by a HMAC key.
// Note that a caller needs to prepare 'signature' with the signature algorithm
// (TPM_ALG_HMAC) and the hash algorithm to use. This function then builds a
// signature of that type.
//  Return Type: TPM_RC
//      TPM_RC_SCHEME           not the proper scheme for this key type
//      TPM_RC_SIGNATURE        if invalid input or signature is not genuine
static TPM_RC CryptHMACVerifySignature(
    OBJECT*         signKey,   // IN: HMAC key signed the hash
    TPM2B_DIGEST*   hashData,  // IN: digest being verified
    TPMT_SIGNATURE* signature  // IN: signature to be verified
)
{
    TPMT_SIGNATURE         test;
    TPMT_KEYEDHASH_SCHEME* keyScheme =
        &signKey->publicArea.parameters.keyedHashDetail.scheme;
    //
    if((signature->sigAlg != TPM_ALG_HMAC)
       || (signature->signature.hmac.hashAlg == TPM_ALG_NULL))
        return TPM_RC_SCHEME;
    // This check is not really needed for verification purposes. However, it does
    // prevent someone from trying to validate a signature using a weaker hash
    // algorithm than otherwise allowed by the key. That is, a key with a scheme
    // other than TMP_ALG_NULL can only be used to validate signatures that have
    // a matching scheme.
    if((keyScheme->scheme != TPM_ALG_NULL)
       && ((keyScheme->scheme != signature->sigAlg)
           || (keyScheme->details.hmac.hashAlg != signature->signature.hmac.hashAlg)))
        return TPM_RC_SIGNATURE;
    test.sigAlg                 = signature->sigAlg;
    test.signature.hmac.hashAlg = signature->signature.hmac.hashAlg;

    CryptHmacSign(&test, signKey, hashData);

    // Compare digest
    if(!MemoryEqual(
           &test.signature.hmac.digest,
           &signature->signature.hmac.digest,
           CryptoCommon_HashGetDigestSize(signature->signature.hmac.hashAlg)))
        return TPM_RC_SIGNATURE;

    return TPM_RC_SUCCESS;
}

//*** CryptoCommon_IsSchemeAnonymous()
// This function is used to test a scheme to see if it is an anonymous scheme
// The only anonymous scheme is ECDAA. ECDAA can be used to do things
// like U-Prove.
BOOL CryptoCommon_IsSchemeAnonymous(
    TPM_ALG_ID scheme  // IN: the scheme algorithm to test
)
{
    return scheme == TPM_ALG_ECDAA;
}

//*** CryptoCommon_GetSignHashAlg()
// Get the hash algorithm of signature from a TPMT_SIGNATURE structure.
// It assumes the signature is not NULL
//  This is a function for easy access
TPMI_ALG_HASH
CryptoCommon_GetSignHashAlg(TPMT_SIGNATURE* auth  // IN: signature
)
{
    if(auth->sigAlg == TPM_ALG_NULL)
        FAIL(FATAL_ERROR_INTERNAL);

    // Get authHash algorithm based on signing scheme
    switch(auth->sigAlg)
    {
#if ALG_RSA
        // If RSA is supported, both RSASSA and RSAPSS are required
#  if !ALG_RSASSA || !ALG_RSAPSS
#    error "RSASSA and RSAPSS are required for RSA"
#  endif
        case TPM_ALG_RSASSA:
            return auth->signature.rsassa.hash;
        case TPM_ALG_RSAPSS:
            return auth->signature.rsapss.hash;
#endif  // ALG_RSA

#if ALG_ECC
            // If ECC is defined, ECDSA is mandatory
#  if !ALG_ECDSA
#    error "ECDSA is requried for ECC"
#  endif
        case TPM_ALG_ECDSA:
            // SM2 and ECSCHNORR are optional

#  if ALG_SM2
        case TPM_ALG_SM2:
#  endif
#  if ALG_ECSCHNORR
        case TPM_ALG_ECSCHNORR:
#  endif
            //all ECC signatures look the same
            return auth->signature.ecdsa.hash;

#  if ALG_ECDAA
        // Don't know how to verify an ECDAA signature
        case TPM_ALG_ECDAA:
            break;
#  endif

#endif  // ALG_ECC

        case TPM_ALG_HMAC:
            return auth->signature.hmac.hashAlg;

        default:
            break;
    }
    return TPM_ALG_NULL;
}

//*** CryptoCommon_GetSignSchemeHashAlg()
// Get the hash algorithm for the given signing scheme.
TPMI_ALG_HASH
CryptoCommon_GetSignSchemeHashAlg(TPMT_SIG_SCHEME* scheme  // IN: scheme
)
{
    switch(scheme->scheme)
    {
#if ALG_RSASSA
        case TPM_ALG_RSASSA:
            return scheme->details.rsassa.hashAlg;
#endif  // ALG_RSASSA
#if ALG_RSAPSS
        case TPM_ALG_RSAPSS:
            return scheme->details.rsapss.hashAlg;
#endif  // ALG_RSAPSS
#if ALG_ECDSA
        case TPM_ALG_ECDSA:
            return scheme->details.ecdsa.hashAlg;
#endif  // ALG_ECDSA
#if ALG_ECDAA
        case TPM_ALG_ECDAA:
            return scheme->details.ecdaa.hashAlg;
#endif  // ALG_ECDAA
#if ALG_SM2
        case TPM_ALG_SM2:
            return scheme->details.sm2.hashAlg;
#endif  // ALG_SM2
#if ALG_ECSCHNORR
        case TPM_ALG_ECSCHNORR:
            return scheme->details.ecschnorr.hashAlg;
#endif  // ALG_ECSCHNORR
        case TPM_ALG_HMAC:
            return scheme->details.hmac.hashAlg;
    }
    return TPM_ALG_NULL;
}

//*** CryptIsSplitSign()
// This function us used to determine if the signing operation is a split
// signing operation that required a TPM2_Commit().
//
BOOL CryptIsSplitSign(TPM_ALG_ID scheme  // IN: the algorithm selector
)
{
    switch(scheme)
    {
#if ALG_ECDAA
        case TPM_ALG_ECDAA:
            return TRUE;
            break;
#endif  // ALG_ECDAA
        default:
            return FALSE;
            break;
    }
}

//*** CryptoCommon_IsAsymSignScheme()
// This function indicates if a scheme algorithm is a sign algorithm valid for the
// public key type.
BOOL CryptoCommon_IsAsymSignScheme(
    TPMI_ALG_PUBLIC publicType,  // IN: Type of the object
    TPM_ALG_ID      scheme       // IN: the scheme
)
{
    BOOL isSignScheme = TRUE;

#if !ALG_RSA && !ALG_ECC
    NOT_REFERENCED(scheme);
#endif  // !ALG_RSA && !ALG_ECC

    switch(publicType)
    {
#if ALG_RSA
        case TPM_ALG_RSA:
            switch(scheme)
            {
#  if !ALG_RSASSA || !ALG_RSAPSS
#    error "RSASSA and PSAPSS required if RSA used."
#  endif
                case TPM_ALG_RSASSA:
                case TPM_ALG_RSAPSS:
                    break;
                default:
                    isSignScheme = FALSE;
                    break;
            }
            break;
#endif  // ALG_RSA

#if ALG_ECC
        // If ECC is implemented ECDSA is required
        case TPM_ALG_ECC:
#  if !ALG_ECDSA
#    error "ECDSA required if ECC enabled."
#  endif
            switch(scheme)
            {
                case TPM_ALG_ECDSA:
#  if ALG_ECDAA  // ECDAA is optional
                case TPM_ALG_ECDAA:
#  endif
#  if ALG_ECSCHNORR  // Schnorr is also optional
                case TPM_ALG_ECSCHNORR:
#  endif
#  if ALG_SM2  // SM2 is optional
                case TPM_ALG_SM2:
#  endif
                    break;
                default:
                    isSignScheme = FALSE;
                    break;
            }
            break;
#endif  // ALG_ECC
        default:
            isSignScheme = FALSE;
            break;
    }
    return isSignScheme;
}

//*** CryptIsValidSignScheme()
// This function checks that a signing scheme is valid. This includes verifying
// that the scheme signing algorithm is compatible with the signing object type
// and that the scheme specifies a valid hash algorithm.
static BOOL CryptIsValidSignScheme(
    TPMI_ALG_PUBLIC  publicType,  // IN: Type of the object
    TPMT_SIG_SCHEME* scheme       // IN: the signing scheme
)
{
    BOOL isValidSignScheme = TRUE;

    switch(publicType)
    {
#if ALG_RSA
        case TPM_ALG_RSA:
            isValidSignScheme =
                CryptoCommon_IsAsymSignScheme(publicType, scheme->scheme);
            break;
#endif  // ALG_RSA

#if ALG_ECC
        case TPM_ALG_ECC:
            isValidSignScheme =
                CryptoCommon_IsAsymSignScheme(publicType, scheme->scheme);
            break;
#endif  // ALG_ECC

        case TPM_ALG_KEYEDHASH:
            if(scheme->scheme != TPM_ALG_HMAC)
            {
                isValidSignScheme = FALSE;
            }
            break;

        default:
            isValidSignScheme = FALSE;
            break;
    }

    // Ensure that a valid hash algorithm is specified. Pass 'flag' = FALSE to
    // indicate that TPM_ALG_NULL should not be treated as valid.
    //
    switch(scheme->scheme)
    {
#if ALG_RSASSA
        case TPM_ALG_RSASSA:
            isValidSignScheme =
                isValidSignScheme
                && CryptoHash_IsValidAlg(scheme->details.rsassa.hashAlg,
                                         /* flag = */ FALSE);
            break;
#endif  // ALG_RSASSA
#if ALG_RSAPSS
        case TPM_ALG_RSAPSS:
            isValidSignScheme =
                isValidSignScheme
                && CryptoHash_IsValidAlg(scheme->details.rsapss.hashAlg,
                                         /* flag = */ FALSE);
            break;
#endif  // ALG_RSAPSS
#if ALG_ECDSA
        case TPM_ALG_ECDSA:
            isValidSignScheme =
                isValidSignScheme
                && CryptoHash_IsValidAlg(scheme->details.ecdsa.hashAlg,
                                         /* flag = */ FALSE);
            break;
#endif  // ALG_ECDSA
#if ALG_ECDAA
        case TPM_ALG_ECDAA:
            // The ECDAA scheme contains a counter value, which we need to ignore for the check.
            isValidSignScheme =
                isValidSignScheme
                && CryptoHash_IsValidAlg(scheme->details.ecdaa.hashAlg,
                                         /* flag = */ FALSE);
            break;
#endif  // ALG_ECDAA
#if ALG_SM2
        case TPM_ALG_SM2:
            isValidSignScheme = isValidSignScheme
                                && CryptoHash_IsValidAlg(scheme->details.sm2.hashAlg,
                                                         /* flag = */ FALSE);
            break;
#endif  // ALG_SM2
#if ALG_ECSCHNORR
        case TPM_ALG_ECSCHNORR:
            isValidSignScheme =
                isValidSignScheme
                && CryptoHash_IsValidAlg(scheme->details.ecschnorr.hashAlg,
                                         /* flag = */ FALSE);
            break;
#endif  // ALG_ECSCHNORR
        case TPM_ALG_HMAC:
            isValidSignScheme = isValidSignScheme
                                && CryptoHash_IsValidAlg(scheme->details.hmac.hashAlg,
                                                         /* flag = */ FALSE);
            break;
        case TPM_ALG_NULL:
            // Nothing to do
            break;
        default:
            // Unrecognized scheme.
            return FALSE;
    }
    return isValidSignScheme;
}

//*** CryptoCommon_CompareSignSchemes()
// This function checks that the two given signing schemes are the same.
BOOL CryptoCommon_CompareSignSchemes(TPMT_SIG_SCHEME* schemeA,
                                     TPMT_SIG_SCHEME* schemeB)
{
    // Check that the scheme algs are equal.
    if(schemeA->scheme != schemeB->scheme)
    {
        return FALSE;
    }
    // Compare the scheme-specific details.
    switch(schemeA->scheme)
    {
#if ALG_RSASSA
        case TPM_ALG_RSASSA:
            return schemeA->details.rsassa.hashAlg == schemeB->details.rsassa.hashAlg;
#endif  // ALG_RSASSA
#if ALG_RSAPSS
        case TPM_ALG_RSAPSS:
            return schemeA->details.rsapss.hashAlg == schemeB->details.rsapss.hashAlg;
#endif  // ALG_RSAPSS
#if ALG_ECDSA
        case TPM_ALG_ECDSA:
            return schemeA->details.ecdsa.hashAlg == schemeB->details.ecdsa.hashAlg;
#endif  // ALG_ECDSA
#if ALG_ECDAA
        case TPM_ALG_ECDAA:
            // The ECDAA scheme contains a counter value, which we need to ignore for the comparison.
            return schemeA->details.ecdaa.hashAlg == schemeB->details.ecdaa.hashAlg;
#endif  // ALG_ECDAA
#if ALG_SM2
        case TPM_ALG_SM2:
            return schemeA->details.sm2.hashAlg == schemeB->details.sm2.hashAlg;
#endif  // ALG_SM2
#if ALG_ECSCHNORR
        case TPM_ALG_ECSCHNORR:
            return schemeA->details.ecschnorr.hashAlg
                   == schemeB->details.ecschnorr.hashAlg;
#endif  // ALG_ECSCHNORR
        case TPM_ALG_HMAC:
            return schemeA->details.hmac.hashAlg == schemeB->details.hmac.hashAlg;
        case TPM_ALG_NULL:
            // Nothing to do
            return TRUE;
    }
    // If we got here, it's because some signing scheme wasn't reflected in the above list.
    FAIL_BOOL(FATAL_ERROR_INTERNAL);
}

//***  ObjectTypeHasImmutableSignScheme()
// Tells whether the object type implies that the object has an immutable
// signing scheme. That is, the object supports signing but it does not allow
// overriding the scheme via TPMT_SIG_SCHEME.
//
//  Return Type: BOOL
//      TRUE(1)         object type has an immutable signing scheme
//      FALSE(0)        object type is not a signing object, or is a signing
//                      object with a mutable signing scheme
BOOL ObjectTypeHasImmutableSignScheme(TPMI_ALG_PUBLIC objectType)
{
    switch(objectType)
    {
#if ALG_MLDSA
        case TPM_ALG_MLDSA:
            return TRUE;
#endif  // ALG_MLDSA
#if ALG_HASH_MLDSA
        case TPM_ALG_HASH_MLDSA:
            return TRUE;
#endif  // ALG_HASH_MLDSA
    }
    return FALSE;
}

//*** CryptoCommon_GetObjectSignScheme()
// Selects the legacy TPMT_SIG_SCHEME signing scheme to use based on the object,
// if it can be used for signing and if it supports TPMT_SIG_SCHEME.
// For non-legacy signing keys (e.g., ML-DSA, HashML-DSA) the cryptographic
// scheme used is only ever based on the properties of the key itself, and
// cannot be overridden by passing a TPMT_SIG_SCHEME to the crypto interface.
// For such keys, this function will set `scheme->scheme` to TPM_ALG_NULL and
// return TRUE.
//
//  Return Type: BOOL
//      TRUE(1)         scheme returned (including TPM_ALG_NULL)
//      FALSE(0)        object can't be used for signing
BOOL CryptoCommon_GetObjectSignScheme(OBJECT*          signObject,  // IN: signing key
                                      TPMT_SIG_SCHEME* scheme  // OUT: signing scheme
)
{
    TPMT_PUBLIC* publicArea;

    if(signObject == NULL)
    {
        return FALSE;
    }

    publicArea = &signObject->publicArea;

    // Non-legacy signing keys: TPMT_SIG_SCHEME is not supported or relevant.
    if(ObjectTypeHasImmutableSignScheme(publicArea->type))
    {
        scheme->scheme = TPM_ALG_NULL;
        return TRUE;
    }

    // Select the scheme algorithm ID from the public area
    switch(publicArea->type)
    {
#if ALG_RSA
        case TPM_ALG_RSA:
            scheme->scheme = publicArea->parameters.rsaDetail.scheme.scheme;
            break;
#endif  // ALG_RSA
#if ALG_ECC
        case TPM_ALG_ECC:
            scheme->scheme = publicArea->parameters.eccDetail.scheme.scheme;
            break;
#endif  // ALG_ECC
        case TPM_ALG_KEYEDHASH:
            scheme->scheme = publicArea->parameters.keyedHashDetail.scheme.scheme;
            break;
        default:
            // Only digital signature and keyed-hash keys can be
            // used for signing. A symmetric cipher can be used to encrypt and
            // decrypt but can't be used for signing.
            return FALSE;
    }

    // Populate the scheme details from the public area
    switch(scheme->scheme)
    {
#if ALG_RSASSA
        case TPM_ALG_RSASSA:
            scheme->details.rsassa =
                publicArea->parameters.rsaDetail.scheme.details.rsassa;
            break;
#endif  // ALG_RSASSA
#if ALG_RSAPSS
        case TPM_ALG_RSAPSS:
            scheme->details.rsapss =
                publicArea->parameters.rsaDetail.scheme.details.rsapss;
            break;
#endif  // ALG_RSAPSS
#if ALG_ECDSA
        case TPM_ALG_ECDSA:
            scheme->details.ecdsa =
                publicArea->parameters.eccDetail.scheme.details.ecdsa;
            break;
#endif  // ALG_ECDSA
#if ALG_ECDAA
        case TPM_ALG_ECDAA:
            scheme->details.ecdaa =
                publicArea->parameters.eccDetail.scheme.details.ecdaa;
            break;
#endif  // ALG_ECDAA
#if ALG_SM2
        case TPM_ALG_SM2:
            scheme->details.sm2 = publicArea->parameters.eccDetail.scheme.details.sm2;
            break;
#endif  // ALG_SM2
#if ALG_ECSCHNORR
        case TPM_ALG_ECSCHNORR:
            scheme->details.ecschnorr =
                publicArea->parameters.eccDetail.scheme.details.ecschnorr;
            break;
#endif  // ALG_ECSCHNORR
        case TPM_ALG_HMAC:
            scheme->details.hmac =
                publicArea->parameters.keyedHashDetail.scheme.details.hmac;
            break;
        case TPM_ALG_NULL:
            // Nothing to do
            break;
        default:
            // The object has a scheme, but it is not a signing scheme.
            return FALSE;
    }

    return TRUE;
}

//*** CryptoCommon_SelectSignScheme()
//
// Selects the legacy TPMT_SIG_SCHEME signing scheme to use based on the object,
// and some "override" scheme (e.g., passed in from a command that allows
// overriding the signing scheme, e.g., `inScheme` from TPM2_Sign or TPM2_Quote).
//
// For non-legacy signing keys (e.g., ML-DSA, HashML-DSA) the cryptographic
// scheme used is only ever based on the properties of the key itself, and
// cannot be overridden by passing a TPMT_SIG_SCHEME to the crypto interface.
// For such keys, or if `signObject` is TPM_RH_NULL this function will set
// `scheme->scheme` to TPM_ALG_NULL and
// return TRUE.
//
// For legacy signing keys that support the "override" behavior:
// If a default scheme is defined in object, the default scheme should be chosen,
// otherwise, the input scheme should be chosen.
// In the case that both object and input scheme have a non-NULL scheme
// algorithm, if the schemes are compatible, the input scheme will be chosen.
// Before returning, this function checks that the selected scheme is valid.
//
// This function should not be called if 'signObject->publicArea.type' ==
// ALG_SYMCIPHER.
//
//  Return Type: BOOL
//      TRUE(1)         scheme selected, may be TPM_ALG_NULL
//      FALSE(0)        a valid signing scheme could not be selected for this object
BOOL CryptoCommon_SelectSignScheme(OBJECT*          signObject,  // IN: signing key
                                   TPMT_SIG_SCHEME* scheme  // IN/OUT: signing scheme
)
{
    TPMT_SIG_SCHEME objectScheme;
    BOOL            OK = TRUE;

    // If the signHandle is TPM_RH_NULL, then the NULL scheme is used, regardless
    // of the setting of scheme
    if(signObject == NULL)
    {
        scheme->scheme = TPM_ALG_NULL;
        return TRUE;
    }

    // Non-legacy signing keys: TPMT_SIG_SCHEME is not supported or relevant.
    if(ObjectTypeHasImmutableSignScheme(signObject->publicArea.type))
    {
        scheme->scheme = TPM_ALG_NULL;
        return TRUE;
    }

    // Get the signing scheme to use, based on the object and input scheme.
    if(!CryptoCommon_GetObjectSignScheme(signObject, &objectScheme))
    {
        return FALSE;
    }

    // If the object doesn't have a default scheme, then use the
    // input scheme.
    if(objectScheme.scheme == TPM_ALG_NULL)
    {
        // Input and default can't both be NULL
        OK = (scheme->scheme != TPM_ALG_NULL);
    }
    else if(scheme->scheme == TPM_ALG_NULL)
    {
        // input scheme is NULL so use default

        // First, check to see if the default requires that the caller
        // provided scheme data
        OK = !CryptIsSplitSign(objectScheme.scheme);
        if(OK)
        {
            // The object has a scheme and the input is TPM_ALG_NULL so copy
            // the object scheme as the final scheme. It is better to use a
            // structure copy than a copy of the individual fields.
            *scheme = objectScheme;
        }
    }
    else
    {
        // Both input and object have scheme selectors
        // If the scheme and the hash are not the same then...
        // NOTE: the reason that there is no copy here is that the input
        // might contain extra data for a split signing scheme and that
        // data is not in the object so, it has to be preserved.
        OK = CryptoCommon_CompareSignSchemes(&objectScheme, scheme);
    }

    if(OK)
    {
        // Check that the scheme is compatible with the key type and has a
        // valid hash algorithm specified.
        OK = CryptIsValidSignScheme(signObject->publicArea.type, scheme);
    }

    return OK;
}

//*** CryptoCommon_SignDigest()
// Sign a digest with asymmetric key or HMAC.
// This function is called by attestation commands and the generic TPM2_Sign
// command.
// This function checks the key scheme and digest size.  It does not
// check if the sign operation is allowed for restricted key.  It should be
// checked before the function is called.
// The function will assert if the key is not a signing key.
//
//  Return Type: TPM_RC
//      TPM_RC_SCHEME      'signScheme' is not compatible with the signing key type
//      TPM_RC_VALUE       'digest' value is greater than the modulus of
//                         'signHandle' or size of 'hashData' does not match hash
//                         algorithm in'signScheme' (for an RSA key);
//                         invalid commit status or failed to generate "r" value
//                         (for an ECC key)
TPM_RC
CryptoCommon_SignDigest(OBJECT*              signKey,     // IN: signing key
                        TPMT_SIG_SCHEME*     signScheme,  // IN: sign scheme.
                        TPM2B_DIGEST*        digest,    // IN: The digest being signed
                        TPM2B_SIGNATURE_CTX* context,   // IN: Optional context
                        TPMT_SIGNATURE*      signature  // OUT: signature
)
{
    TPM_RC result = TPM_RC_SCHEME;

    UNUSED_PARAMETER(context);

    // Initialize signature based on scheme
    // Note: for some algorithms, scheme is TPM_ALG_NULL and instead we initialize
    // the signature based on the properties of the key.
    // 185TODO: Refactor this so that we don't have to pass around a placeholder TPMT_SIG_SCHEME
    signature->sigAlg = signScheme->scheme;
    switch(signKey->publicArea.type)
    {
#if ALG_MLDSA
        case TPM_ALG_MLDSA:
            signature->sigAlg = TPM_ALG_MLDSA;
#endif  // ALG_MLDSA
#if ALG_HASH_MLDSA
        case TPM_ALG_HASH_MLDSA:
            signature->sigAlg = TPM_ALG_HASH_MLDSA;
            break;
#endif  // ALG_HASH_MLDSA
    }

    // If the signature algorithm is TPM_ALG_NULL or the signing key is NULL,
    // then we are done
    if((signature->sigAlg == TPM_ALG_NULL) || (signKey == NULL))
        return TPM_RC_SUCCESS;

    switch(signature->sigAlg)
    {
#if ALG_RSASSA
        case TPM_ALG_RSASSA:
            signature->signature.rsassa.hash = signScheme->details.rsassa.hashAlg;
            break;
#endif  // ALG_RSASSA
#if ALG_RSAPSS
        case TPM_ALG_RSAPSS:
            signature->signature.rsapss.hash = signScheme->details.rsapss.hashAlg;
            break;
#endif  // ALG_RSAPSS
#if ALG_ECDSA
        case TPM_ALG_ECDSA:
            signature->signature.ecdsa.hash = signScheme->details.ecdsa.hashAlg;
            break;
#endif  // ALG_ECDSA
#if ALG_ECDAA
        case TPM_ALG_ECDAA:
            // Note: We don't copy the commit count here, because we pass it in to CryptoEcc_Sign below.
            signature->signature.ecdaa.hash = signScheme->details.ecdaa.hashAlg;
            break;
#endif  // ALG_ECDAA
#if ALG_SM2
        case TPM_ALG_SM2:
            signature->signature.sm2.hash = signScheme->details.sm2.hashAlg;
            break;
#endif  // ALG_SM2
#if ALG_ECSCHNORR
        case TPM_ALG_ECSCHNORR:
            signature->signature.ecschnorr.hash =
                signScheme->details.ecschnorr.hashAlg;
            break;
#endif  // ALG_ECSCHNORR
#if ALG_MLDSA
        case TPM_ALG_MLDSA:
            break;
#endif  // ALG_MLDSA
#if ALG_HASH_MLDSA
        case TPM_ALG_HASH_MLDSA:
            break;
#endif  // ALG_HASH_MLDSA
        case TPM_ALG_HMAC:
            signature->signature.hmac.hashAlg = signScheme->details.hmac.hashAlg;
            break;
        default:
            // Unrecognized scheme
            return TPM_RC_SCHEME;
    }

    // perform sign operation based on different key type
    switch(signKey->publicArea.type)
    {
#if ALG_RSA
        case TPM_ALG_RSA:
            result = CryptoRsa_Sign(signature, signKey, digest, NULL);
            break;
#endif  // ALG_RSA
#if ALG_ECC
        case TPM_ALG_ECC:
            // The reason that signScheme is passed to CryptoEcc_Sign but not to the
            // other signing methods is that the signing for ECC may be split and
            // need the 'r' value that is in the scheme but not in the signature.
            result = CryptoEcc_Sign(
                signature, signKey, digest, (TPMT_ECC_SCHEME*)signScheme, NULL);
            break;
#endif  // ALG_ECC
#if ALG_MLDSA
        case TPM_ALG_MLDSA:
#  if MLDSA_SIGN_EXTERNAL_MU_SUPPORTED
            if(!signKey->publicArea.parameters.mldsaDetail.allowExternalMu)
            {
                return TPM_RC_EXT_MU;
            }
            result = CryptoMldsa_SignMu(
                signKey->publicArea.parameters.mldsaDetail.parameterSet,
                &signKey->publicArea.unique.mldsa,
                &signKey->sensitive.sensitive.mldsa,
                &digest->b,
                &signature->signature.mldsa);
            break;
#  else
            return TPM_RC_EXT_MU;
#  endif  // MLDSA_SIGN_EXTERNAL_MU_SUPPORTED
#endif    // ALG_MLDSA
#if ALG_HASH_MLDSA
        case TPM_ALG_HASH_MLDSA:
            // 185TODO
            break;
#endif  // ALG_HASH_MLDSA
        case TPM_ALG_KEYEDHASH:
            result = CryptHmacSign(signature, signKey, digest);
            break;
        default:
            FAIL(FATAL_ERROR_INTERNAL);
            break;
    }
    return result;
}

//*** CryptoCommon_ValidateDigestSignature()
// This function is used to verify a signature over a digest.  It is called by
// TPM2_VerifyDigestSignature() and ...
//
// Since this operation only requires use of a public key, no consistency
// checks are necessary for the key to signature type because a caller can load
// any public key that they like with any scheme that they like. This routine
// simply makes sure that the signature is correct, whatever the type.
//
//  Return Type: TPM_RC
//      TPM_RC_SIGNATURE            the signature is not genuine
//      TPM_RC_SCHEME               the scheme is not supported
//      TPM_RC_HANDLE               an HMAC key was selected but the
//                                  private part of the key is not loaded
TPM_RC
CryptoCommon_ValidateDigestSignature(
    TPMI_DH_OBJECT       keyHandle,  // IN: The handle of sign key
    TPM2B_SIGNATURE_CTX* context,    // IN: Optional context
    TPM2B_DIGEST*        digest,     // IN: The digest being validated
    TPMT_SIGNATURE*      signature   // IN: signature
)
{
    // NOTE: HandleToObject will either return a pointer to a loaded object or
    // will assert. It will never return a non-valid value. This makes it save
    // to initialize 'publicArea' with the return value from HandleToObject()
    // without checking it first.
    OBJECT*      signObject = HandleToObject(keyHandle);
    TPMT_PUBLIC* publicArea = &signObject->publicArea;
    TPM_RC       result     = TPM_RC_SCHEME;

    // 185TODO
    UNUSED_PARAMETER(context);

    // The input unmarshaling should prevent any input signature from being
    // a NULL signature, but just in case
    if(signature->sigAlg == TPM_ALG_NULL)
        return TPM_RC_SIGNATURE;

    switch(publicArea->type)
    {
#if ALG_RSA
        case TPM_ALG_RSA:
        {
            //
            // Call RSA code to verify signature
            result = CryptoRsa_ValidateSignature(signature, signObject, digest);
            break;
        }
#endif  // ALG_RSA
#if ALG_ECC
        case TPM_ALG_ECC:
            result = CryptoEcc_ValidateSignature(signature, signObject, digest);
            break;
#endif  // ALG_ECC
#if ALG_MLDSA
        case TPM_ALG_MLDSA:
#  if MLDSA_VERIFY_EXTERNAL_MU_SUPPORTED
            if(!signObject->publicArea.parameters.mldsaDetail.allowExternalMu)
            {
                return TPM_RC_EXT_MU;
            }
            result = CryptoMldsa_VerifyMu(
                signObject->publicArea.parameters.mldsaDetail.parameterSet,
                &signObject->publicArea.unique.mldsa,
                &digest->b,
                &signature->signature.mldsa);
            break;
#  else
            return TPM_RC_EXT_MU;
#  endif  // MLDSA_VERIFY_EXTERNAL_MU_SUPPORTED
#endif    // ALG_MLDSA
#if ALG_HASH_MLDSA
        case TPM_ALG_HASH_MLDSA:
            // 185TODO
            break;
#endif  // ALG_HASH_MLDSA
        case TPM_ALG_KEYEDHASH:
            if(signObject->attributes.publicOnly)
                result = TPM_RCS_HANDLE;
            else
                result = CryptHMACVerifySignature(signObject, digest, signature);
            break;
        default:
            break;
    }
    return result;
}
