//** Introduction
//
//  This module contains the interfaces to the CryptoEngine and provides
//  miscellaneous cryptographic functions in support of the TPM.
//

//** Includes
#include "Tpm.h"
#include "Marshal.h"
#include "CryptoUtil.h"
#if ALG_MLDSA
#  include "CryptoMldsa_Interface.h"
#endif  // ALG_MLDSA
#if ALG_MLKEM
#  include "CryptoMlkem_Interface.h"
#  include "CryptKem.h"
#endif  // ALG_MLKEM
#include "private/LabeledKem.h"

//*** CryptGenerateKeyedHash()
// This function creates a keyedHash object.
// Return type: TPM_RC
//      TPM_RC_NO_RESULT    cannot get values from random number generator
//      TPM_RC_SIZE         sensitive data size is larger than allowed for
//                          the scheme
static TPM_RC CryptGenerateKeyedHash(
    TPMT_PUBLIC* publicArea,                 // IN/OUT: the public area template
                                             //     for the new key.
    TPMT_SENSITIVE*        sensitive,        // OUT: sensitive area
    TPMS_SENSITIVE_CREATE* sensitiveCreate,  // IN: sensitive creation data
    RAND_STATE*            rand              // IN: "entropy" source
)
{
    TPMT_KEYEDHASH_SCHEME* scheme;
    TPM_ALG_ID             hashAlg;
    UINT16                 digestSize;

    scheme = &publicArea->parameters.keyedHashDetail.scheme;

    if(publicArea->type != TPM_ALG_KEYEDHASH)
        return TPM_RC_FAILURE;

    // Pick the limiting hash algorithm
    if(scheme->scheme == TPM_ALG_NULL)
        hashAlg = publicArea->nameAlg;
    else if(scheme->scheme == TPM_ALG_XOR)
        hashAlg = scheme->details.xor_.hashAlg;
    else
        hashAlg = scheme->details.hmac.hashAlg;
    digestSize = CryptoCommon_HashGetDigestSize(hashAlg);

    // if this is a signing or a decryption key, then the limit
    // for the data size is the block size of the hash. This limit
    // is set because larger values have lower entropy because of the
    // HMAC function. The lower limit is 1/2 the size of the digest
    //
    //If the user provided the key, check that it is a proper size
    if(sensitiveCreate->data.t.size != 0)
    {
        if(IS_ATTRIBUTE(publicArea->objectAttributes, TPMA_OBJECT, decrypt)
           || IS_ATTRIBUTE(publicArea->objectAttributes, TPMA_OBJECT, sign))
        {
            if(sensitiveCreate->data.t.size > CryptoCommon_HashGetBlockSize(hashAlg))
            {
                return TPM_RC_SIZE;
            }
#if 0  // May make this a FIPS-mode requirement
            if(sensitiveCreate->data.t.size < (digestSize / 2))
                return TPM_RC_SIZE;
#endif
        }
        // If this is a data blob, then anything that will get past the unmarshaling
        // is OK
        MemoryCopy2B(&sensitive->sensitive.bits.b,
                     &sensitiveCreate->data.b,
                     sizeof(sensitive->sensitive.bits.t.buffer));
    }
    else
    {
        // The TPM is going to generate the data so set the size to be the
        // size of the digest of the algorithm
        sensitive->sensitive.bits.t.size = CryptoRand_DRBG_Generate(
            rand, sensitive->sensitive.bits.t.buffer, digestSize);
        if(sensitive->sensitive.bits.t.size == 0)
            return (_plat__InFailureMode()) ? TPM_RC_FAILURE : TPM_RC_NO_RESULT;
    }
    return TPM_RC_SUCCESS;
}

//**** ************************************************************************
//** Symmetric Functions
//**** ************************************************************************

//*** ParmDecryptSym()
//  This function performs parameter decryption using symmetric block cipher.
/*(See Part 1 specification)
// Symmetric parameter decryption
//      When parameter decryption uses a symmetric block cipher, a decryption
//      key and IV will be generated from:
//      KDFa(hash, sessionAuth, "CFB", nonceNewer, nonceOlder, bits)    (24)
//      Where:
//      hash            the hash function associated with the session
//      sessionAuth     the sessionAuth associated with the session
//      nonceNewer      nonceCaller for a command
//      nonceOlder      nonceTPM for a command
//      bits            the number of bits required for the symmetric key
//                      plus an IV
*/
TPM_RC ParmDecryptSym(TPM_ALG_ID symAlg,         // IN: the symmetric algorithm
                      TPM_ALG_ID hash,           // IN: hash algorithm for KDFa
                      UINT16     keySizeInBits,  // IN: the key size in bits
                      TPM2B*     key,            // IN: KDF HMAC key
                      TPM2B*     nonceCaller,    // IN: nonce caller
                      TPM2B*     nonceTpm,       // IN: nonce TPM
                      UINT32     dataSize,       // IN: size of parameter buffer
                      BYTE*      data            // OUT: buffer to be decrypted
)
{
    // KDF output buffer
    // It contains parameters for the CFB encryption
    // From MSB to LSB, they are the key and iv
    BYTE symParmString[MAX_SYM_KEY_BYTES + MAX_SYM_BLOCK_SIZE];
    // Symmetric key size in byte
    UINT16   keySize = (keySizeInBits + 7) / 8;
    TPM2B_IV iv;

    iv.t.size = CryptoSym_GetBlockSize(symAlg, keySizeInBits);
    // If there is decryption to do...
    if(iv.t.size > 0)
    {
        // Generate key and iv
        CryptoKdf_KDFa(hash,
                       key,
                       CFB_KEY,
                       nonceCaller,
                       nonceTpm,
                       keySizeInBits + (iv.t.size * 8),
                       symParmString,
                       NULL,
                       FALSE);
        MemoryCopy(iv.t.buffer, &symParmString[keySize], iv.t.size);

        return CryptoSym_Decrypt(data,
                                 symAlg,
                                 keySizeInBits,
                                 symParmString,
                                 &iv,
                                 TPM_ALG_CFB,
                                 dataSize,
                                 data);
    }
    return TPM_RC_SUCCESS;
}

//*** ParmEncryptSym()
//  This function performs parameter encryption using symmetric block cipher.
/*(See part 1 specification)
//      When parameter decryption uses a symmetric block cipher, an encryption
//      key and IV will be generated from:
//      KDFa(hash, sessionAuth, "CFB", nonceNewer, nonceOlder, bits)    (24)
//      Where:
//      hash            the hash function associated with the session
//      sessionAuth     the sessionAuth associated with the session
//      nonceNewer      nonceTPM for a response
//      nonceOlder      nonceCaller for a response
//      bits            the number of bits required for the symmetric key
//                      plus an IV
*/
TPM_RC ParmEncryptSym(TPM_ALG_ID symAlg,         // IN: symmetric algorithm
                      TPM_ALG_ID hash,           // IN: hash algorithm for KDFa
                      UINT16     keySizeInBits,  // IN: symmetric key size in bits
                      TPM2B*     key,            // IN: KDF HMAC key
                      TPM2B*     nonceCaller,    // IN: nonce caller
                      TPM2B*     nonceTpm,       // IN: nonce TPM
                      UINT32     dataSize,       // IN: size of parameter buffer
                      BYTE*      data            // OUT: buffer to be encrypted
)
{
    // KDF output buffer
    // It contains parameters for the CFB encryption
    BYTE symParmString[MAX_SYM_KEY_BYTES + MAX_SYM_BLOCK_SIZE];

    // Symmetric key size in bytes
    UINT16   keySize = (keySizeInBits + 7) / 8;

    TPM2B_IV iv;

    iv.t.size = CryptoSym_GetBlockSize(symAlg, keySizeInBits);
    // See if there is any encryption to do
    if(iv.t.size > 0)
    {
        // Generate key and iv
        CryptoKdf_KDFa(hash,
                       key,
                       CFB_KEY,
                       nonceTpm,
                       nonceCaller,
                       keySizeInBits + (iv.t.size * 8),
                       symParmString,
                       NULL,
                       FALSE);
        MemoryCopy(iv.t.buffer, &symParmString[keySize], iv.t.size);

        return CryptoSym_Encrypt(data,
                                 symAlg,
                                 keySizeInBits,
                                 symParmString,
                                 &iv,
                                 TPM_ALG_CFB,
                                 dataSize,
                                 data);
    }
    return TPM_RC_SUCCESS;
}

//*** CryptGenerateKeySymmetric()
// This function generates a symmetric cipher key. The derivation process is
// determined by the type of the provided 'rand'
// Return type: TPM_RC
//      TPM_RC_NO_RESULT    cannot get a random value
//      TPM_RC_KEY_SIZE     key size in the public area does not match the size
//                          in the sensitive creation area
//      TPM_RC_KEY          provided key value is not allowed
static TPM_RC CryptGenerateKeySymmetric(
    TPMT_PUBLIC* publicArea,                 // IN/OUT: The public area template
                                             //     for the new key.
    TPMT_SENSITIVE*        sensitive,        // OUT: sensitive area
    TPMS_SENSITIVE_CREATE* sensitiveCreate,  // IN: sensitive creation data
    RAND_STATE*            rand              // IN: the "entropy" source for
)
{
    UINT16 keyBits = publicArea->parameters.symDetail.sym.keyBits.sym;
    TPM_RC result;
    //
    // only do multiples of RADIX_BITS
    if((keyBits % RADIX_BITS) != 0)
        return TPM_RC_KEY_SIZE;
    // If this is not a new key, then the provided key data must be the right size
    if(sensitiveCreate->data.t.size != 0)
    {
        result = CryptoSym_KeyValidate(&publicArea->parameters.symDetail.sym,
                                       (TPM2B_SYM_KEY*)&sensitiveCreate->data);
        if(result == TPM_RC_SUCCESS)
            MemoryCopy2B(&sensitive->sensitive.sym.b,
                         &sensitiveCreate->data.b,
                         sizeof(sensitive->sensitive.sym.t.buffer));
    }
    else
    {
        sensitive->sensitive.sym.t.size = CryptoRand_DRBG_Generate(
            rand, sensitive->sensitive.sym.t.buffer, BITS_TO_BYTES(keyBits));
        if(_plat__InFailureMode())
            result = TPM_RC_FAILURE;
        else if(sensitive->sensitive.sym.t.size == 0)
            result = TPM_RC_NO_RESULT;
        else
            result = TPM_RC_SUCCESS;
    }
    return result;
}

//*** CryptXORObfuscation()
// This function implements XOR obfuscation. It should not be called if the
// hash algorithm is not implemented.
TPM_RC CryptXORObfuscation(TPM_ALG_ID hash,      // IN: hash algorithm for KDF
                           TPM2B*     key,       // IN: KDF key
                           TPM2B*     contextU,  // IN: contextU
                           TPM2B*     contextV,  // IN: contextV
                           UINT32     dataSize,  // IN: size of data buffer
                           BYTE*      data       // IN/OUT: data to be XORed in place
)
{
    BYTE   mask[MAX_DIGEST_SIZE];  // Allocate a digest sized buffer
    BYTE*  pm;
    UINT32 i;
    UINT32 counter     = 0;
    UINT16 hLen        = CryptoCommon_HashGetDigestSize(hash);
    UINT32 requestSize = dataSize * 8;
    INT32  remainBytes = (INT32)dataSize;

    pAssert_RC((key != NULL) && (data != NULL) && (hLen != 0));

    // Call KDFa to generate XOR mask
    for(; remainBytes > 0; remainBytes -= hLen)
    {
        // Make a call to KDFa to get next iteration
        CryptoKdf_KDFa(hash,
                       key,
                       XOR_KEY,
                       contextU,
                       contextV,
                       requestSize,
                       mask,
                       &counter,
                       TRUE);

        // XOR next piece of the data
        pm = mask;
        for(i = hLen < remainBytes ? hLen : remainBytes; i > 0; i--)
            *data++ ^= *pm++;
    }
    return TPM_RC_SUCCESS;
}

//****************************************************************************
//** Initialization and shut down
//****************************************************************************

//*** CryptoCommon_Init()
// This function is called when the TPM receives a _TPM_Init indication.
//
// NOTE: The hash algorithms do not have to be tested, they just need to be
// available. They have to be tested before the TPM can accept HMAC authorization
// or return any result that relies on a hash algorithm.
//  Return Type: BOOL
//      TRUE(1)         initializations succeeded
//      FALSE(0)        initialization failed and caller should place the TPM into
//                      Failure Mode
BOOL CryptoCommon_Init(void)
{
    BOOL ok;
    // Initialize the vector of implemented algorithms
    AlgorithmGetImplementedVector(&g_implementedAlgorithms);

    // Indicate that all test are necessary
    CryptoCommon_InitializeToTest();

    ok = CryptoSym_LibInit();
    ok = ok && CryptoRand_LibInit();
    ok = ok && CryptoHash_LibInit();
    ok = ok && CryptoKdf_LibInit();
#if ALG_RSA
    ok = ok && CryptoRsa_LibInit();
#endif  // ALG_RSA
#if ALG_ECC
    ok = ok && CryptoEcc_LibInit();
#endif  // ALG_ECC
    return ok;
}

//*** CryptoCommon_Startup()
// This function is called by TPM2_Startup() to initialize the functions in
// this cryptographic library and in the provided CryptoLibrary. This function
// and CryptUtilInit() are both provided so that the implementation may move the
// initialization around to get the best interaction.
//  Return Type: BOOL
//      TRUE(1)         startup succeeded
//      FALSE(0)        startup failed and caller should place the TPM into
//                      Failure Mode
BOOL CryptoCommon_Startup(STARTUP_TYPE type  // IN: the startup type
)
{
    BOOL ok;

    // May actually be referenced (if ALG_ECC below)
    NOT_REFERENCED(type);

    ok = CryptoSym_LibStartup();
    ok = ok && CryptoRand_LibStartup();
    ok = ok && CryptoHash_LibStartup();
    ok = ok && CryptoKdf_LibStartup();
#if ALG_RSA
    ok = ok && CryptoRsa_LibStartup();
#endif  // ALG_RSA
#if ALG_ECC
    ok = ok && CryptoEcc_LibStartup();
    // Don't directly check for SU_RESET because that is the default
    if(ok && (type != SU_RESTART) && (type != SU_RESUME))
    {
        // If the shutdown was orderly, then the values recovered from NV will
        // be OK to use.
        // Get a new  random commit nonce
        gr.commitNonce.t.size = sizeof(gr.commitNonce.t.buffer);
        CryptoRand_Generate(gr.commitNonce.t.size, gr.commitNonce.t.buffer);
        // Reset the counter and commit array
        gr.commitCounter = 0;
        MemorySet(gr.commitArray, 0, sizeof(gr.commitArray));
    }
#endif  // ALG_ECC
    return ok;
}

//****************************************************************************
//** Algorithm-Independent Functions
//****************************************************************************
//*** Introduction
// These functions are used generically when a function of a general type
// (e.g., symmetric encryption) is required.  The functions will modify the
// parameters as required to interface to the indicated algorithms.
//
//*** CryptoCommon_IsAsymAlgorithm()
// This function indicates if an algorithm is an asymmetric algorithm.
//  Return Type: BOOL
//      TRUE(1)         if it is an asymmetric algorithm
//      FALSE(0)        if it is not an asymmetric algorithm
BOOL CryptoCommon_IsAsymAlgorithm(TPM_ALG_ID algID  // IN: algorithm ID
)
{
    switch(algID)
    {
#if ALG_RSA
        case TPM_ALG_RSA:
            return TRUE;
#endif
#if ALG_ECC
        case TPM_ALG_ECC:
            return TRUE;
#endif
#if ALG_MLKEM
        case TPM_ALG_MLKEM:
            return TRUE;
#endif
#if ALG_MLDSA
        case TPM_ALG_MLDSA:
            return TRUE;
#endif
        default:
            break;
    }

    return FALSE;
}

//*** CryptoCommon_SecretEncrypt()
// This function creates a secret value and its associated secret structure using
// an asymmetric algorithm.
//
// This function is used by TPM2_Rewrap() TPM2_MakeCredential(),
// and TPM2_Duplicate().
//  Return Type: TPM_RC
//      TPM_RC_ATTRIBUTES   'keyHandle' does not reference a valid decryption key
//      TPM_RC_KEY          invalid ECC key (public point is not on the curve)
//      TPM_RC_SCHEME       RSA key with an unsupported padding scheme
//      TPM_RC_VALUE        numeric value of the data to be decrypted is greater
//                          than the RSA key modulus
TPM_RC
CryptoCommon_SecretEncrypt(OBJECT*      encryptKey,  // IN: encryption key object
                           const TPM2B* label,  // IN: a null-terminated string as L
                           TPM2B_DATA*  data,   // OUT: secret value
                           TPM2B_ENCRYPTED_SECRET* secret  // OUT: secret structure
)
{
    if(data == NULL || secret == NULL)
    {
        return TPM_RC_FAILURE;
    }

    // TpmKdf_KDFe was fixed to not add a NULL byte as per NIST.SP.800-56Cr2.pdf
    // (required for ACVP tests). This check ensures backwards compatibility with
    // previous versions of the TPM reference code by verifying the label itself
    // has a NULL terminator.  Note the TPM spec specifies that the label must be NULL
    // terminated.  This is only a "new" failure path in the sense that it adds a
    // runtime check of hardcoded constants; provided the code is correct it will never
    // fail, and running the compliance tests will verify this isn't hit.
    // 185TODO: Support both null-terminated and non-null-terminated labels
    // from KDFa and KDFe so we don't have to check this here.
    if((label == NULL) || (label->size == 0) || (label->buffer[label->size - 1] != 0))
    {
        return TPM_RC_FAILURE;
    }

    if(!IS_ATTRIBUTE(encryptKey->publicArea.objectAttributes, TPMA_OBJECT, decrypt))
    {
        return TPM_RC_ATTRIBUTES;
    }

    switch(encryptKey->publicArea.type)
    {
#if ALG_RSA
        case TPM_ALG_RSA:
        {
            return LabeledKemRsa_Encapsulate(
                encryptKey,
                encryptKey->publicArea.nameAlg,
                &encryptKey->publicArea.parameters.rsaDetail.scheme,
                label,
                data,
                secret);
        }
        break;
#endif  // ALG_RSA

#if ALG_ECC
        case TPM_ALG_ECC:
        {
            return LabeledKemEcc_Encapsulate(
                encryptKey,
                encryptKey->publicArea.parameters.eccDetail.curveID,
                encryptKey->publicArea.nameAlg,
                label,
                data,
                secret);
        }
        break;
#endif  // ALG_ECC
#if ALG_MLKEM
        case TPM_ALG_MLKEM:
        {
            return LabeledKemMlkem_Encapsulate(
                &encryptKey->publicArea.unique.mlkem,
                encryptKey->publicArea.parameters.mlkemDetail.parameterSet,
                encryptKey->publicArea.nameAlg,
                label,
                data,
                secret);
        }
        break;
#endif  // ALG_MLKEM
    }

    FAIL_RC(FATAL_ERROR_INTERNAL);
}

//*** CryptoCommon_SecretDecrypt()
// Decrypt a secret value by asymmetric (or symmetric) algorithm
// This function is used for ActivateCredential and Import for asymmetric
// decryption, and StartAuthSession for both asymmetric and symmetric
// decryption process
//
//  Return Type: TPM_RC
//      TPM_RC_ATTRIBUTES        RSA key is not a decryption key
//      TPM_RC_BINDING           Invalid RSA key (public and private parts are not
//                               cryptographically bound.
//      TPM_RC_ECC_POINT         ECC point in the secret is not on the curve
//      TPM_RC_INSUFFICIENT      failed to retrieve ECC point from the secret
//      TPM_RC_NO_RESULT         multiplication resulted in ECC point at infinity
//      TPM_RC_SIZE              data to decrypt is not of the same size as RSA key
//      TPM_RC_VALUE             For RSA key, numeric value of the encrypted data is
//                               greater than the modulus, or the recovered data is
//                               larger than the output buffer.
//                               For keyedHash or symmetric key, the secret is
//                               larger than the size of the digest produced by
//                               the name algorithm.
//      TPM_RC_FAILURE           internal error
TPM_RC
CryptoCommon_SecretDecrypt(
    OBJECT*      decryptKey,         // IN: decrypt key
    TPM2B_NONCE* nonceCaller,        // IN: nonceCaller.  It is needed for
                                     //     symmetric decryption.  For
                                     //     asymmetric decryption, this
                                     //     parameter is NULL
    const TPM2B*            label,   // IN: a value for L
    TPM2B_ENCRYPTED_SECRET* secret,  // IN: input secret
    TPM2B_DATA*             data     // OUT: decrypted secret value
)
{
    TPM_RC result = TPM_RC_SUCCESS;

    // TpmKdf_KDFe was fixed to not add a NULL byte as per NIST.SP.800-56Cr2.pdf
    // (required for ACVP tests). This check ensures backwards compatibility with
    // previous versions of the TPM reference code by verifying the label itself
    // has a NULL terminator.  Note the TPM spec specifies that the label must be NULL
    // terminated.  This is only a "new" failure path in the sense that it adds a
    // runtime check of hardcoded constants; provided the code is correct it will never
    // fail, and running the compliance tests will verify this isn't hit.
    // 185TODO: Support both null-terminated and non-null-terminated labels
    // from KDFa and KDFe so we don't have to check this here.
    if((label == NULL) || (label->size == 0) || (label->buffer[label->size - 1] != 0))
    {
        return TPM_RC_FAILURE;
    }

    // Decryption for secret
    switch(decryptKey->publicArea.type)
    {
#if ALG_RSA
        case TPM_ALG_RSA:
        {
            return LabeledKemRsa_Decapsulate(
                decryptKey,
                decryptKey->publicArea.nameAlg,
                &decryptKey->publicArea.parameters.rsaDetail.scheme,
                label,
                secret,
                data);
        }
        break;
#endif  // ALG_RSA
#if ALG_ECC
        case TPM_ALG_ECC:
        {
            return LabeledKemEcc_Decapsulate(
                decryptKey,
                decryptKey->publicArea.parameters.eccDetail.curveID,
                decryptKey->publicArea.nameAlg,
                label,
                secret,
                data);
        }
        break;
#endif  // ALG_ECC
#if ALG_MLKEM
        case TPM_ALG_MLKEM:
        {
            return LabeledKemMlkem_Decapsulate(
                &decryptKey->sensitive.sensitive.mlkem,
                &decryptKey->publicArea.unique.mlkem,
                decryptKey->publicArea.parameters.mlkemDetail.parameterSet,
                decryptKey->publicArea.nameAlg,
                label,
                secret,
                data);
        }
        break;
#endif  // ALG_MLKEM
#if !ALG_KEYEDHASH
#  error "KEYEDHASH support is required"
#endif
        case TPM_ALG_KEYEDHASH:
            // The seed size can not be bigger than the digest size of nameAlg
            if(secret->t.size
               > CryptoCommon_HashGetDigestSize(decryptKey->publicArea.nameAlg))
                result = TPM_RC_VALUE;
            else
            {
                // Retrieve seed by XOR Obfuscation:
                //    seed = XOR(secret, hash, key, nonceCaller, nullNonce)
                //    where:
                //    secret  the secret parameter from the TPM2_StartAuthHMAC
                //            command that contains the seed value
                //    hash    nameAlg  of tpmKey
                //    key     the key or data value in the object referenced by
                //            entityHandle in the TPM2_StartAuthHMAC command
                //    nonceCaller the parameter from the TPM2_StartAuthHMAC command
                //    nullNonce   a zero-length nonce
                // XOR Obfuscation in place
                result = CryptXORObfuscation(decryptKey->publicArea.nameAlg,
                                             &decryptKey->sensitive.sensitive.bits.b,
                                             &nonceCaller->b,
                                             NULL,
                                             secret->t.size,
                                             secret->t.secret);
                if(result != TPM_RC_SUCCESS)
                    return result;

                // Copy decrypted seed
                MemoryCopy2B(&data->b, &secret->b, sizeof(data->t.buffer));
            }
            break;
        case TPM_ALG_SYMCIPHER:
        {
            TPM2B_IV             iv = {{0}};
            TPMT_SYM_DEF_OBJECT* symDef;
            // The seed size can not be bigger than the digest size of nameAlg
            if(secret->t.size
               > CryptoCommon_HashGetDigestSize(decryptKey->publicArea.nameAlg))
                result = TPM_RC_VALUE;
            else
            {
                symDef = &decryptKey->publicArea.parameters.symDetail.sym;
                iv.t.size =
                    CryptoSym_GetBlockSize(symDef->algorithm, symDef->keyBits.sym);
                if(iv.t.size == 0)
                    return TPM_RC_FAILURE;
                if(nonceCaller->t.size >= iv.t.size)
                {
                    MemoryCopy(iv.t.buffer, nonceCaller->t.buffer, iv.t.size);
                }
                else
                {
                    if(nonceCaller->t.size > sizeof(iv.t.buffer))
                        return TPM_RC_FAILURE;
                    MemoryCopy(
                        iv.b.buffer, nonceCaller->t.buffer, nonceCaller->t.size);
                }
                // make sure secret will fit
                if(secret->t.size > sizeof(data->t.buffer))
                    return TPM_RC_FAILURE;
                data->t.size = secret->t.size;
                // CFB decrypt, using nonceCaller as iv
                CryptoSym_Decrypt(data->t.buffer,
                                  symDef->algorithm,
                                  symDef->keyBits.sym,
                                  decryptKey->sensitive.sensitive.sym.t.buffer,
                                  &iv,
                                  TPM_ALG_CFB,
                                  secret->t.size,
                                  secret->t.secret);
            }
        }
        break;
        default:
            FAIL(FATAL_ERROR_INTERNAL);
            break;
    }
    return result;
}

//*** CryptoCommon_ParameterEncryption()
// This function does in-place encryption of a response parameter.
TPM_RC CryptoCommon_ParameterEncryption(
    TPM_HANDLE handle,             // IN: encrypt session handle
    TPM2B*     nonceCaller,        // IN: nonce caller
    INT32      bufferSize,         // IN: size of parameter buffer
    UINT16     leadingSizeInByte,  // IN: the size of the leading size field in
                                   //     bytes
    TPM2B_AUTH* extraKey,          // IN: additional key material other than
                                   //     sessionAuth
    BYTE* buffer                   // IN/OUT: parameter buffer to be encrypted
)
{
    SESSION* session = SessionGet(handle);  // encrypt session
    pAssert_RC(session);

    TPM2B_TYPE(TEMP_KEY,
               (sizeof(extraKey->t.buffer) + sizeof(session->sessionKey.t.buffer)));
    TPM2B_TEMP_KEY key;             // encryption key
    UINT16         cipherSize = 0;  // size of cipher text

    if(bufferSize < leadingSizeInByte)
    {
        FAIL_RC(FATAL_ERROR_INTERNAL);
    }

    // Parameter encryption for a non-2B is not supported.
    if(leadingSizeInByte != 2)
    {
        FAIL_RC(FATAL_ERROR_INTERNAL);
    }

    // Retrieve encrypted data size.
    if(UINT16_Unmarshal(&cipherSize, &buffer, &bufferSize) != TPM_RC_SUCCESS)
    {
        FAIL_RC(FATAL_ERROR_INTERNAL);
    }

    if(cipherSize > bufferSize)
    {
        FAIL_RC(FATAL_ERROR_INTERNAL);
    }

    // Compute encryption key by concatenating sessionKey with extra key
    MemoryCopy2B(&key.b, &session->sessionKey.b, sizeof(key.t.buffer));
    MemoryConcat2B(&key.b, &extraKey->b, sizeof(key.t.buffer));

    TPM_RC result;
    if(session->symmetric.algorithm == TPM_ALG_XOR)
    {
        // XOR parameter encryption formulation:
        //    XOR(parameter, hash, sessionAuth, nonceNewer, nonceOlder)
        result = CryptXORObfuscation(session->authHashAlg,
                                     &(key.b),
                                     &(session->nonceTPM.b),
                                     nonceCaller,
                                     (UINT32)cipherSize,
                                     buffer);
    }
    else
    {
        result = ParmEncryptSym(session->symmetric.algorithm,
                                session->authHashAlg,
                                session->symmetric.keyBits.aes,
                                &(key.b),
                                nonceCaller,
                                &(session->nonceTPM.b),
                                (UINT32)cipherSize,
                                buffer);
    }
    return result;
}

//*** CryptoCommon_ParameterDecryption()
// This function does in-place decryption of a command parameter.
//  Return Type: TPM_RC
//      TPM_RC_SIZE             The number of bytes in the input buffer is less than
//                              the number of bytes to be decrypted.
TPM_RC
CryptoCommon_ParameterDecryption(
    TPM_HANDLE handle,             // IN: encrypted session handle
    TPM2B*     nonceCaller,        // IN: nonce caller
    INT32      bufferSize,         // IN: size of parameter buffer
    UINT16     leadingSizeInByte,  // IN: the size of the leading size field in
                                   //     byte
    TPM2B_AUTH* extraKey,          // IN: the authValue
    BYTE*       buffer             // IN/OUT: parameter buffer to be decrypted
)
{
    SESSION* session = SessionGet(handle);  // encrypt session
    pAssert_RC(session);

    // The HMAC key is going to be the concatenation of the session key and any
    // additional key material (like the authValue). The size of both of these
    // is the size of the buffer which can contain a TPMT_HA.
    TPM2B_TYPE(HMAC_KEY,
               (sizeof(extraKey->t.buffer) + sizeof(session->sessionKey.t.buffer)));
    TPM2B_HMAC_KEY key;             // decryption key
    UINT16         cipherSize = 0;  // size of ciphertext

    if(bufferSize < leadingSizeInByte)
    {
        return TPM_RC_INSUFFICIENT;
    }

    // Parameter encryption for a non-2B is not supported.
    if(leadingSizeInByte != 2)
    {
        FAIL_RC(FATAL_ERROR_INTERNAL);
        return TPM_RC_SIZE;
    }

    // Retrieve encrypted data size.
    if(UINT16_Unmarshal(&cipherSize, &buffer, &bufferSize) != TPM_RC_SUCCESS)
    {
        return TPM_RC_INSUFFICIENT;
    }

    if(cipherSize > MAX_COMMAND_SIZE || bufferSize < 0
       || (UINT32)cipherSize > (UINT32)bufferSize)
    {
        return TPM_RC_SIZE;
    }

    // Compute decryption key by concatenating sessionAuth with extra input key
    MemoryCopy2B(&key.b, &session->sessionKey.b, sizeof(key.t.buffer));
    MemoryConcat2B(&key.b, &extraKey->b, sizeof(key.t.buffer));

    TPM_RC result;
    if(session->symmetric.algorithm == TPM_ALG_XOR)
    {
        // XOR parameter decryption formulation:
        //    XOR(parameter, hash, sessionAuth, nonceNewer, nonceOlder)
        // Call XOR obfuscation function
        result = CryptXORObfuscation(session->authHashAlg,
                                     &key.b,
                                     nonceCaller,
                                     &(session->nonceTPM.b),
                                     (UINT32)cipherSize,
                                     buffer);
    }
    else
    {
        // Assume that it is one of the symmetric block ciphers.
        result = ParmDecryptSym(session->symmetric.algorithm,
                                session->authHashAlg,
                                session->symmetric.keyBits.sym,
                                &key.b,
                                nonceCaller,
                                &session->nonceTPM.b,
                                (UINT32)cipherSize,
                                buffer);
    }

    return result;
}

//*** CryptComputeSymmetricUnique()
// This function computes the unique field in public area for symmetric objects.
void CryptComputeSymmetricUnique(
    TPMT_PUBLIC*    publicArea,  // IN: the object's public area
    TPMT_SENSITIVE* sensitive,   // IN: the associated sensitive area
    TPM2B_DIGEST*   unique       // OUT: unique buffer
)
{
    TPM2B* sensitiveBuffer;
    switch(sensitive->sensitiveType)
    {
#if ALG_RSA
        case TPM_ALG_RSA:
            sensitiveBuffer = &sensitive->sensitive.rsa.b;
            break;
#endif  // ALG_RSA
#if ALG_ECC
        case TPM_ALG_ECC:
            sensitiveBuffer = &sensitive->sensitive.ecc.b;
            break;
#endif  // ALG_ECC
#if ALG_KEYEDHASH
        case TPM_ALG_KEYEDHASH:
            sensitiveBuffer = &sensitive->sensitive.bits.b;
            break;
#endif  // ALG_KEYEDHASH
#if ALG_SYMCIPHER
        case TPM_ALG_SYMCIPHER:
            sensitiveBuffer = &sensitive->sensitive.sym.b;
            break;
#endif  // ALG_SYMCIPHER
        default:
            // Trying to compute the unique area for an unsupported type of object.
            FAIL_VOID(FATAL_ERROR_INTERNAL);
    }
    // For parents (symmetric and derivation), use an HMAC to compute
    // the 'unique' field
    if(IS_ATTRIBUTE(publicArea->objectAttributes, TPMA_OBJECT, restricted)
       && IS_ATTRIBUTE(publicArea->objectAttributes, TPMA_OBJECT, decrypt))
    {
        // Unique field is HMAC(sensitive->seedValue, sensitive->sensitive)
        HMAC_STATE hmacState;
        unique->b.size = CryptoCommon_HmacStart2B(
            &hmacState, publicArea->nameAlg, &sensitive->seedValue.b);
        CryptoCommon_DigestUpdate2B(&hmacState.hashState, sensitiveBuffer);
        CryptoCommon_HmacEnd2B(&hmacState, &unique->b);
    }
    else
    {
        HASH_STATE hashState;
        // Unique := Hash(sensitive->seedValue || sensitive->sensitive)
        unique->t.size = CryptoHash_HashStart(&hashState, publicArea->nameAlg);
        CryptoCommon_DigestUpdate2B(&hashState, &sensitive->seedValue.b);
        CryptoCommon_DigestUpdate2B(&hashState, sensitiveBuffer);
        CryptoCommon_HashEnd2B(&hashState, &unique->b);
    }
    return;
}

//*** CryptoCommon_CreateObject()
// This function creates an object.
// For an asymmetric key, it will create a key pair and, for a parent key, a seed
// value for child protections.
//
// For an symmetric object, (TPM_ALG_SYMCIPHER or TPM_ALG_KEYEDHASH), it will
// create a secret key if the caller did not provide one. It will create a random
// secret seed value that is hashed with the secret value to create the public
// unique value.
//
// 'publicArea', 'sensitive', and 'sensitiveCreate' are the only required parameters
// and are the only ones that are used by TPM2_Create(). The other parameters
// are optional and are used when the generated Object needs to be deterministic.
// This is the case for both Primary Objects and Derived Objects.
//
// When a seed value is provided, a RAND_STATE will be populated and used for
// all operations in the object generation that require a random number. In the
// simplest case, TPM2_CreatePrimary() will use 'seed', 'label' and 'context' with
// context being the hash of the template. If the Primary Object is in
// the Endorsement hierarchy, it will also populate 'proof' with ehProof.
//
// For derived keys, 'seed' will be the secret value from the parent, 'label' and
// 'context' will be set according to the parameters of TPM2_CreateLoaded() and
// 'hashAlg' will be set which causes the RAND_STATE to be a KDF generator.
//
//  Return Type: TPM_RC
//      TPM_RC_KEY          a provided key is not an allowed value
//      TPM_RC_KEY_SIZE     key size in the public area does not match the size
//                          in the sensitive creation area for a symmetric key
//      TPM_RC_NO_RESULT    unable to get random values (only in derivation)
//      TPM_RC_RANGE        for an RSA key, the exponent is not supported
//      TPM_RC_SIZE         sensitive data size is larger than allowed for the
//                          scheme for a keyed hash object
//      TPM_RC_VALUE        exponent is not prime or could not find a prime using
//                          the provided parameters for an RSA key;
//                          unsupported name algorithm for an ECC key
TPM_RC
CryptoCommon_CreateObject(
    OBJECT*                object,           // IN: new object structure pointer
    TPMS_SENSITIVE_CREATE* sensitiveCreate,  // IN: sensitive creation
    RAND_STATE*            rand              // IN: the random number generator
                                             //      to use
)
{
    TPMT_PUBLIC*    publicArea = &object->publicArea;
    TPMT_SENSITIVE* sensitive  = &object->sensitive;
    TPM_RC          result     = TPM_RC_SUCCESS;
    //
    // Set the sensitive type for the object
    sensitive->sensitiveType = publicArea->type;

    // For all objects, copy the initial authorization data
    sensitive->authValue = sensitiveCreate->userAuth;

    // If the TPM is the source of the data, set the size of the provided data to
    // zero so that there's no confusion about what to do.
    if(IS_ATTRIBUTE(publicArea->objectAttributes, TPMA_OBJECT, sensitiveDataOrigin))
        sensitiveCreate->data.t.size = 0;

    // Generate the key and unique fields for the asymmetric keys and just the
    // sensitive value for symmetric object
    switch(publicArea->type)
    {
#if ALG_RSA
        // Create RSA key
        case TPM_ALG_RSA:
            // RSA uses full object so that it has a place to put the private
            // exponent
            result = CryptoRsa_GenerateKey(publicArea, sensitive, rand);
            break;
#endif  // ALG_RSA

#if ALG_ECC
        // Create ECC key
        case TPM_ALG_ECC:
            result = CryptoEcc_GenerateKey(publicArea, sensitive, rand);
            break;
#endif  // ALG_ECC
#if ALG_MLDSA
        // Create ML-DSA key
        case TPM_ALG_MLDSA:
            result = CryptoMldsa_GenerateKey(
                publicArea->parameters.mldsaDetail.parameterSet,
                rand,
                &publicArea->unique.mldsa,
                &sensitive->sensitive.mldsa);
            break;
#endif  // ALG_MLDSA
#if ALG_MLKEM
        // Create ML-KEM key
        case TPM_ALG_MLKEM:
            result = CryptoMlkem_GenerateKey(
                publicArea->parameters.mlkemDetail.parameterSet,
                rand,
                &publicArea->unique.mlkem,
                &sensitive->sensitive.mlkem);
            break;
#endif  // ALG_MLKEM
        case TPM_ALG_SYMCIPHER:
            result = CryptGenerateKeySymmetric(
                publicArea, sensitive, sensitiveCreate, rand);
            break;
        case TPM_ALG_KEYEDHASH:
            result =
                CryptGenerateKeyedHash(publicArea, sensitive, sensitiveCreate, rand);
            break;
        default:
            FAIL(FATAL_ERROR_INTERNAL);
            break;
    }
    if(result != TPM_RC_SUCCESS)
        return result;
    // Create the sensitive seed value
    // If this is a primary key in the endorsement hierarchy, stir the DRBG state
    // This implementation uses both shProof and ehProof to make sure that there
    // is no leakage of either.
    if(object->attributes.primary && object->attributes.epsHierarchy)
    {
        CryptoRand_DRBG_AdditionalData((DRBG_STATE*)rand, &gp.shProof.b);
        CryptoRand_DRBG_AdditionalData((DRBG_STATE*)rand, &gp.ehProof.b);
    }
    VERIFY_NOT_FAILED();

    // Generate a seedValue that is the size of the digest produced by nameAlg
    sensitive->seedValue.t.size =
        CryptoRand_DRBG_Generate(rand,
                                 sensitive->seedValue.t.buffer,
                                 CryptoCommon_HashGetDigestSize(publicArea->nameAlg));
    if(_plat__InFailureMode())
        return TPM_RC_FAILURE;
    else if(sensitive->seedValue.t.size == 0)
        return TPM_RC_NO_RESULT;
    // For symmetric objects, need to compute the unique value for the public area
    if(publicArea->type == TPM_ALG_SYMCIPHER || publicArea->type == TPM_ALG_KEYEDHASH)
    {
        CryptComputeSymmetricUnique(publicArea, sensitive, &publicArea->unique.sym);
    }
    else
    {
        // if this is an asymmetric key and it isn't a parent, then
        // get rid of the seed.
        if(IS_ATTRIBUTE(publicArea->objectAttributes, TPMA_OBJECT, sign)
           || !IS_ATTRIBUTE(publicArea->objectAttributes, TPMA_OBJECT, restricted))
            memset(&sensitive->seedValue, 0, sizeof(sensitive->seedValue));
    }
    // Compute the name
    PublicMarshalAndComputeName(publicArea, &object->name);
    return result;
}

//*** CryptoCommon_IsAsymDecryptScheme()
// This function indicate if a scheme algorithm is a decrypt algorithm.
BOOL CryptoCommon_IsAsymDecryptScheme(
    TPMI_ALG_PUBLIC publicType,  // IN: Type of the object
    TPM_ALG_ID      scheme       // IN: the scheme
)
{
    BOOL isDecryptScheme = TRUE;

#if !ALG_RSA && !ALG_ECC
    NOT_REFERENCED(scheme);
#endif  // !ALG_RSA && !ALG_ECC

    switch(publicType)
    {
#if ALG_RSA
        case TPM_ALG_RSA:
            switch(scheme)
            {
                case TPM_ALG_RSAES:
                case TPM_ALG_OAEP:
                    break;
                default:
                    isDecryptScheme = FALSE;
                    break;
            }
            break;
#endif  // ALG_RSA

#if ALG_ECC
        // If ECC is implemented ECDH is required
        case TPM_ALG_ECC:
            switch(scheme)
            {
#  if !ALG_ECDH
#    error "ECDH is required for ECC"
#  endif
                case TPM_ALG_ECDH:
#  if ALG_SM2
                case TPM_ALG_SM2:
#  endif
#  if ALG_ECMQV
                case TPM_ALG_ECMQV:
#  endif
                    break;
                default:
                    isDecryptScheme = FALSE;
                    break;
            }
            break;
#endif  // ALG_ECC
        default:
            isDecryptScheme = FALSE;
            break;
    }
    return isDecryptScheme;
}

//*** CryptoCommon_SelectSymDefObject()
// This function gets the symmetric parameters from the given object.
//
// Object types that can be restricted-decryption objects (e.g., RSA, ECC, SYMCIPHER, MLKEM)
// have symmetric parameters for child objects.
//
// This function returns FALSE for other types of objects (e.g., KEYEDHASH objects).
//
//  Return Type: BOOL
//      TRUE(1)         scheme selected
//      FALSE(0)        object is NULL, or type does not support child object symmetric parameters
BOOL CryptoCommon_SelectSymDefObject(
    OBJECT*              object,       // IN: signing key
    TPMT_SYM_DEF_OBJECT* symDefObject  // OUT: symmetric parameters
)
{
    TPMT_SYM_DEF_OBJECT* objectSym;
    TPMT_PUBLIC*         publicArea;

    if(object == NULL)
    {
        return FALSE;
    }
    publicArea = &object->publicArea;

    // Select the scheme algorithm ID from the public area
    switch(publicArea->type)
    {
#if ALG_RSA
        case TPM_ALG_RSA:
            objectSym = &publicArea->parameters.rsaDetail.symmetric;
            break;
#endif  // ALG_RSA
#if ALG_ECC
        case TPM_ALG_ECC:
            objectSym = &publicArea->parameters.eccDetail.symmetric;
            break;
#endif  // ALG_ECC
        case TPM_ALG_SYMCIPHER:
            objectSym = &publicArea->parameters.symDetail.sym;
            break;
#if ALG_MLKEM
        case TPM_ALG_MLKEM:
            objectSym = &publicArea->parameters.mlkemDetail.symmetric;
            break;
#endif  // ALG_MLKEM
        default:
            // Only asymmetric key types (RSA, ECC, MLKEM) and SYMCIPHER objects
            // can be used as parent objects.
            return FALSE;
    }

    symDefObject->algorithm = objectSym->algorithm;
    switch(symDefObject->algorithm)
    {
#if ALG_AES
        case TPM_ALG_AES:
            symDefObject->keyBits.aes = objectSym->keyBits.aes;
            break;
#endif  // ALG_AES
#if ALG_SM4
        case TPM_ALG_SM4:
            symDefObject->keyBits.sm4 = objectSym->keyBits.sm4;
            break;
#endif  // ALG_SM4
#if ALG_CAMELLIA
        case TPM_ALG_CAMELLIA:
            symDefObject->keyBits.camellia = objectSym->keyBits.camellia;
            break;
#endif  // ALG_CAMELLIA
        case TPM_ALG_XOR:
            symDefObject->keyBits.xor_ = objectSym->keyBits.xor_;
            break;
        case TPM_ALG_NULL:
            // Nothing to do
            break;
        default:
            // The object's symmetric algorithm was not in the above list.
            FAIL_BOOL(FATAL_ERROR_INTERNAL);
    }
    return TRUE;
}

//*** CryptoCommon_GetTestResult()
// This function returns the results of a self-test function.
// Note: the behavior in this function is NOT the correct behavior for a real
// TPM implementation.  An artificial behavior is placed here due to the
// limitation of a software simulation environment.  For the correct behavior,
// consult the part 3 specification for TPM2_GetTestResult().
TPM_RC
CryptoCommon_GetTestResult(TPM2B_MAX_BUFFER* outData  // OUT: test result data
)
{
    outData->t.size = 0;
    return TPM_RC_SUCCESS;
}

//*** CryptoCommon_ValidateKeys()
// This function is used to verify that the key material of and object is valid.
// For a 'publicOnly' object, the key is verified for size and, if it is an ECC
// key, it is verified to be on the specified curve. For a key with a sensitive
// area, the binding between the public and private parts of the key are verified.
// If the nameAlg of the key is TPM_ALG_NULL, then the size of the sensitive area
// is verified but the public portion is not verified, unless the key is an RSA key.
// For an RSA key, the reason for loading the sensitive area is to use it. The
// only way to use a private RSA key is to compute the private exponent. To compute
// the private exponent, the public modulus is used.
//  Return Type: TPM_RC
//      TPM_RC_BINDING      the public and private parts are not cryptographically
//                          bound
//      TPM_RC_HASH         cannot have a publicOnly key with nameAlg of TPM_ALG_NULL
//      TPM_RC_KEY          the public unique is not valid
//      TPM_RC_KEY_SIZE     the private area key is not valid
//      TPM_RC_TYPE         the types of the sensitive and private parts do not match
TPM_RC
CryptoCommon_ValidateKeys(TPMT_PUBLIC*    publicArea,
                          TPMT_SENSITIVE* sensitive,
                          TPM_RC          blamePublic,
                          TPM_RC          blameSensitive)
{
    TPM_RC result;
#if ALG_RSA || ALG_ECC
    UINT16 keySizeInBytes = 0;
#endif  // ALG_RSA || ALG_ECC
    UINT16 digestSize         = CryptoCommon_HashGetDigestSize(publicArea->nameAlg);
    TPMU_PUBLIC_PARMS* params = &publicArea->parameters;
    TPMU_PUBLIC_ID*    unique = &publicArea->unique;

    if(sensitive != NULL)
    {
        // Make sure that the types of the public and sensitive are compatible
        if(publicArea->type != sensitive->sensitiveType)
        {
            return TPM_RCS_TYPE + blameSensitive;
        }
        // Make sure that the authValue is not bigger than allowed
        // If there is no name algorithm, then the size just needs to be less than
        // the maximum size of the buffer used for authorization. That size check
        // was made during unmarshaling of the sensitive area
        if((sensitive->authValue.t.size) > digestSize && (digestSize > 0))
        {
            return TPM_RCS_SIZE + blameSensitive;
        }
    }
    switch(publicArea->type)
    {
#if ALG_RSA
        case TPM_ALG_RSA:
            keySizeInBytes = BITS_TO_BYTES(params->rsaDetail.keyBits);

            // Regardless of whether there is a sensitive area, the public modulus
            // needs to have the correct size. Otherwise, it can't be used for
            // any public key operation nor can it be used to compute the private
            // exponent.
            // NOTE: This implementation only supports key sizes that are multiples
            // of 1024 bits which means that the MSb of the 0th byte will always be
            // SET in any prime and in the public modulus.
            if((unique->rsa.t.size != keySizeInBytes)
               || (unique->rsa.t.buffer[0] < 0x80))
            {
                return TPM_RCS_KEY + blamePublic;
            }

            if(params->rsaDetail.exponent != 0 && params->rsaDetail.exponent < 7)
            {
                return TPM_RCS_VALUE + blamePublic;
            }

            if(sensitive != NULL)
            {
                // If there is a sensitive area, it has to be the correct size
                // including having the correct high order bit SET.
                if(((sensitive->sensitive.rsa.t.size * 2) != keySizeInBytes)
                   || (sensitive->sensitive.rsa.t.buffer[0] < 0x80))
                {
                    return TPM_RCS_KEY_SIZE + blameSensitive;
                }
            }
            break;
#endif
#if ALG_ECC
        case TPM_ALG_ECC:
        {
            TPMI_ECC_CURVE curveId;
            curveId        = params->eccDetail.curveID;
            keySizeInBytes = BITS_TO_BYTES(CryptoEcc_GetKeySizeForCurve(curveId));
            if(sensitive == NULL)
            {
                // Validate the public key size
                if(unique->ecc.x.t.size != keySizeInBytes
                   || unique->ecc.y.t.size != keySizeInBytes)
                {
                    return TPM_RCS_KEY + blamePublic;
                }

                if(publicArea->nameAlg != TPM_ALG_NULL)
                {
                    if(!CryptoEcc_IsPointOnCurve(curveId, &unique->ecc))
                    {
                        return TPM_RCS_ECC_POINT + blamePublic;
                    }
                }
            }
            else
            {
                // If the nameAlg is TPM_ALG_NULL, then only verify that the
                // private part of the key is OK.
                if(!CryptoEcc_IsValidPrivateKey(&sensitive->sensitive.ecc, curveId))
                {
                    return TPM_RCS_KEY_SIZE;
                }

                if(publicArea->nameAlg != TPM_ALG_NULL)
                {
                    // Full key load, verify that the public point belongs to the
                    // private key.
                    TPMS_ECC_POINT toCompare;
                    result = CryptoEcc_PointMultiply(
                        &toCompare, curveId, NULL, &sensitive->sensitive.ecc);
                    if(result != TPM_RC_SUCCESS)
                    {
                        return TPM_RCS_BINDING;
                    }
                    else
                    {
                        // Make sure that the private key generated the public key.
                        // The input values and the values produced by the point
                        // multiply may not be the same size so adjust the computed
                        // value to match the size of the input value by adding or
                        // removing zeros.
                        CryptoCommon_AdjustNumberB(&toCompare.x.b,
                                                   unique->ecc.x.t.size);
                        CryptoCommon_AdjustNumberB(&toCompare.y.b,
                                                   unique->ecc.y.t.size);
                        if(!MemoryEqual2B(&unique->ecc.x.b, &toCompare.x.b)
                           || !MemoryEqual2B(&unique->ecc.y.b, &toCompare.y.b))
                        {
                            return TPM_RCS_BINDING;
                        }
                    }
                }
            }
            break;
        }
#endif
#if ALG_MLDSA
        case TPM_ALG_MLDSA:
        {
            UINT16 expectedPubSize = 0;
            switch(params->mldsaDetail.parameterSet)
            {
#  if MLDSA_44
                case TPM_MLDSA_PARMS_44:
                    expectedPubSize = MLDSA_44_PUB_SIZE;
                    break;
#  endif
#  if MLDSA_65
                case TPM_MLDSA_PARMS_65:
                    expectedPubSize = MLDSA_65_PUB_SIZE;
                    break;
#  endif
#  if MLDSA_87
                case TPM_MLDSA_PARMS_87:
                    expectedPubSize = MLDSA_87_PUB_SIZE;
                    break;
#  endif
                default:
                    return TPM_RCS_KEY + blamePublic;
            }

            if(unique->mldsa.t.size != expectedPubSize)
            {
                return TPM_RCS_KEY + blamePublic;
            }

            if(sensitive != NULL)
            {
                if(sensitive->sensitive.mldsa.t.size != MLDSA_PRIVATE_KEY_SEED_SIZE)
                {
                    return TPM_RCS_KEY_SIZE + blameSensitive;
                }

                // As for ECC, a key with no Name commits to no public key, so
                // there is nothing for the sensitive area to be bound to.
                if(publicArea->nameAlg != TPM_ALG_NULL)
                {
                    result =
                        CryptoMldsa_ValidateKeyPair(params->mldsaDetail.parameterSet,
                                                    &unique->mldsa,
                                                    &sensitive->sensitive.mldsa);
                    if(result != TPM_RC_SUCCESS)
                    {
                        return TPM_RCS_BINDING;
                    }
                }
            }
            break;
        }
#endif  // ALG_MLDSA
#if ALG_MLKEM
        case TPM_ALG_MLKEM:
        {
            UINT16 expectedPubSize = 0;
            switch(params->mlkemDetail.parameterSet)
            {
#  if MLKEM_512
                case TPM_MLKEM_PARMS_512:
                    expectedPubSize = MLKEM_512_PUB_SIZE;
                    break;
#  endif
#  if MLKEM_768
                case TPM_MLKEM_PARMS_768:
                    expectedPubSize = MLKEM_768_PUB_SIZE;
                    break;
#  endif
#  if MLKEM_1024
                case TPM_MLKEM_PARMS_1024:
                    expectedPubSize = MLKEM_1024_PUB_SIZE;
                    break;
#  endif
                default:
                    return TPM_RCS_KEY + blamePublic;
            }

            if(unique->mlkem.t.size != expectedPubSize)
            {
                return TPM_RCS_KEY + blamePublic;
            }

            if(sensitive != NULL)
            {
                if(sensitive->sensitive.mlkem.t.size != MLKEM_PRIVATE_KEY_SEED_SIZE)
                {
                    return TPM_RCS_KEY_SIZE + blameSensitive;
                }

                // As for ECC, a key with no Name commits to no public key, so
                // there is nothing for the sensitive area to be bound to.
                if(publicArea->nameAlg != TPM_ALG_NULL)
                {
                    result =
                        CryptoMlkem_ValidateKeyPair(params->mlkemDetail.parameterSet,
                                                    &unique->mlkem,
                                                    &sensitive->sensitive.mlkem);
                    if(result != TPM_RC_SUCCESS)
                    {
                        return TPM_RCS_BINDING;
                    }
                }
            }
            break;
        }
#endif  // ALG_MLKEM
        case TPM_ALG_SYMCIPHER:
            // If public area has a nameAlg, then validate the public area size
            // and if there is also a sensitive area, validate the binding
            if(sensitive == NULL)
            {
                if(unique->sym.t.size != digestSize)
                {
                    return TPM_RCS_KEY + blamePublic;
                }
            }
            else
            {
                result = CryptoSym_KeyValidate(&params->symDetail.sym,
                                               &sensitive->sensitive.sym);
                if(result != TPM_RC_SUCCESS)
                {
                    return result + blameSensitive;
                }

                // If there is a nameAlg, check the binding
                if(publicArea->nameAlg != TPM_ALG_NULL)
                {
                    TPM2B_DIGEST compare;
                    if(sensitive->seedValue.t.size != digestSize)
                    {
                        return TPM_RCS_KEY_SIZE + blameSensitive;
                    }

                    CryptComputeSymmetricUnique(publicArea, sensitive, &compare);
                    if(!MemoryEqual2B(&unique->sym.b, &compare.b))
                    {
                        return TPM_RC_BINDING;
                    }
                }
            }
            break;

        case TPM_ALG_KEYEDHASH:
        {
            // If public area has a nameAlg, then validate the public area size
            // and if there is also a sensitive area, validate the binding
            if(sensitive == NULL)
            {
                if(unique->sym.t.size != digestSize)
                {
                    return TPM_RCS_KEY + blamePublic;
                }
            }
            else
            {
                // For a keyed hash object, the key has to be less than the
                // smaller of the block size of the hash used in the scheme or
                // 128 bytes. The worst case value is limited by the unmarshaling
                // code so the only thing left to be checked is that it does not
                // exceed the block size of the hash algorithm of the scheme.
                TPMT_KEYEDHASH_SCHEME* scheme  = {0};
                UINT16                 maxSize = 0;

                scheme                         = &params->keyedHashDetail.scheme;
                if(scheme->scheme == TPM_ALG_XOR)
                {
                    maxSize =
                        CryptoCommon_HashGetBlockSize(scheme->details.xor_.hashAlg);
                }
                else if(scheme->scheme == TPM_ALG_HMAC)
                {
                    maxSize =
                        CryptoCommon_HashGetBlockSize(scheme->details.hmac.hashAlg);
                }
                else if(scheme->scheme == TPM_ALG_NULL)
                {
                    // Not signing or xor so must be a data block
                    maxSize = 128;
                }
                else
                {
                    return TPM_RCS_SCHEME + blamePublic;
                }

                if(sensitive->sensitive.bits.t.size > maxSize)
                {
                    return TPM_RCS_KEY_SIZE + blameSensitive;
                }

                // If there is a nameAlg, check the binding
                if(publicArea->nameAlg != TPM_ALG_NULL)
                {
                    TPM2B_DIGEST compare;
                    if(sensitive->seedValue.t.size != digestSize)
                    {
                        return TPM_RCS_KEY_SIZE + blameSensitive;
                    }

                    CryptComputeSymmetricUnique(publicArea, sensitive, &compare);
                    if(!MemoryEqual2B(&unique->sym.b, &compare.b))
                    {
                        return TPM_RC_BINDING;
                    }
                }
            }
            break;
        }

        default:
            return TPM_RCS_TYPE + blamePublic;
    }
    // For a parent, need to check that the seedValue is the correct size for
    // protections. It should be at least half the size of the nameAlg
    if(IS_ATTRIBUTE(publicArea->objectAttributes, TPMA_OBJECT, restricted)
       && IS_ATTRIBUTE(publicArea->objectAttributes, TPMA_OBJECT, decrypt)
       && sensitive != NULL && publicArea->nameAlg != TPM_ALG_NULL)
    {
        if((sensitive->seedValue.t.size < (digestSize / 2))
           || (sensitive->seedValue.t.size > digestSize))
        {
            return TPM_RCS_SIZE + blameSensitive;
        }
    }
    return TPM_RC_SUCCESS;
}

//*** CryptoCommon_SelectMac()
// This function is used to set the MAC scheme based on the key parameters and
// the input scheme.
//  Return Type: TPM_RC
//      TPM_RC_SCHEME       the scheme is not a valid mac scheme
//      TPM_RC_TYPE         the input key is not a type that supports a mac
//      TPM_RC_VALUE        the input scheme and the key scheme are not compatible
TPM_RC
CryptoCommon_SelectMac(TPMT_PUBLIC* publicArea, TPMI_ALG_MAC_SCHEME* inMac)
{
    TPM_ALG_ID macAlg = TPM_ALG_NULL;
    switch(publicArea->type)
    {
        case TPM_ALG_KEYEDHASH:
        {
            // Local value to keep lines from getting too long
            TPMT_KEYEDHASH_SCHEME* scheme;
            scheme = &publicArea->parameters.keyedHashDetail.scheme;
            // Expect that the scheme is either HMAC or NULL
            if(scheme->scheme != TPM_ALG_NULL)
                macAlg = scheme->details.hmac.hashAlg;
            break;
        }
        case TPM_ALG_SYMCIPHER:
        {
            TPMT_SYM_DEF_OBJECT* scheme;
            scheme = &publicArea->parameters.symDetail.sym;
            // Expect that the scheme is either valid symmetric cipher or NULL
            if(scheme->algorithm != TPM_ALG_NULL)
                macAlg = scheme->mode.sym;
            break;
        }
        default:
            return TPM_RCS_TYPE;
    }
    // If the input value is not TPM_ALG_NULL ...
    if(*inMac != TPM_ALG_NULL)
    {
        // ... then either the scheme in the key must be TPM_ALG_NULL or the input
        // value must match
        if((macAlg != TPM_ALG_NULL) && (*inMac != macAlg))
            return TPM_RCS_VALUE;
    }
    else
    {
        // Since the input value is TPM_ALG_NULL, then the key value can't be
        // TPM_ALG_NULL
        if(macAlg == TPM_ALG_NULL)
            return TPM_RCS_VALUE;
        *inMac = macAlg;
    }
    if(!CryptoCommon_MacIsValidForKey(publicArea->type, *inMac, FALSE))
        return TPM_RCS_SCHEME;
    return TPM_RC_SUCCESS;
}

//*** CryptoCommon_MacIsValidForKey()
// Check to see if the key type is compatible with the mac type
BOOL CryptoCommon_MacIsValidForKey(TPM_ALG_ID keyType, TPM_ALG_ID macAlg, BOOL flag)
{
    switch(keyType)
    {
        case TPM_ALG_KEYEDHASH:
            return CryptoHash_IsValidAlg(macAlg, flag);
            break;
        case TPM_ALG_SYMCIPHER:
            return CryptoCommon_SmacIsValidAlg(macAlg, flag);
            break;
        default:
            break;
    }
    return FALSE;
}

//*** CryptoCommon_SmacIsValidAlg()
// This function is used to test if an algorithm is a supported SMAC algorithm. It
// needs to be updated as new algorithms are added.
BOOL CryptoCommon_SmacIsValidAlg(TPM_ALG_ID alg,
                                 BOOL FLAG  // IN: Indicates if TPM_ALG_NULL is valid
)
{
    switch(alg)
    {
#if ALG_CMAC
        case TPM_ALG_CMAC:
            return TRUE;
            break;
#endif
        case TPM_ALG_NULL:
            return FLAG;
            break;
        default:
            return FALSE;
    }
}

//*** CryptoCommon_SymModeIsValid()
// Function checks to see if an algorithm ID is a valid, symmetric block cipher
// mode for the TPM. If 'flag' is SET, them TPM_ALG_NULL is a valid mode.
// not include the modes used for SMAC
BOOL CryptoCommon_SymModeIsValid(TPM_ALG_ID mode, BOOL flag)
{
    switch(mode)
    {
#if ALG_CTR
        case TPM_ALG_CTR:
#endif  // ALG_CTR
#if ALG_OFB
        case TPM_ALG_OFB:
#endif  // ALG_OFB
#if ALG_CBC
        case TPM_ALG_CBC:
#endif  // ALG_CBC
#if ALG_CFB
        case TPM_ALG_CFB:
#endif  // ALG_CFB
#if ALG_ECB
        case TPM_ALG_ECB:
#endif  // ALG_ECB
            return TRUE;
        case TPM_ALG_NULL:
            return flag;
            break;
        default:
            break;
    }
    return FALSE;
}
