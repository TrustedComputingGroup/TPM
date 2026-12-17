#include "Tpm.h"
#include <SymCrypt/TpmToSymCrypt.h>
#include <SymCrypt/SymCryptRsaKey.h>

#if ALG_RSA

//*** Sc_RsaRecoverPrime()
// Recover the second prime Q = N / P from the public modulus and the provided
// prime P, and confirm that P divides N. When requested, Q is written to
// 'pbPrimeQ' as a 'cbPrimeQ'-byte big-endian value.
//
//  Return Type: SYMCRYPT_ERROR
//      SYMCRYPT_NO_ERROR          Q was recovered and P divides N
//      SYMCRYPT_INVALID_ARGUMENT  input sizes are inconsistent, P or Q does not
//                                 have the required bit length, or P does not divide N
//      SYMCRYPT_BUFFER_TOO_SMALL  an integer value does not fit its buffer
SYMCRYPT_ERROR Sc_RsaRecoverPrime(const BYTE* pbModulus,
                                  SIZE_T      cbModulus,
                                  const BYTE* pbPrimeP,
                                  SIZE_T      cbPrimeP,
                                  BYTE*       pbPrimeQ,
                                  SIZE_T      cbPrimeQ)
{
    pAssert(pbModulus != NULL);
    pAssert(pbPrimeP != NULL);

    SYMCRYPT_ASYM_ALIGN BYTE bufN[SC_INT_BYTES_N];
    SYMCRYPT_ASYM_ALIGN BYTE bufQ[SC_INT_BYTES_Q];
    SYMCRYPT_ASYM_ALIGN BYTE bufR[SC_INT_BYTES_R];
    SYMCRYPT_ASYM_ALIGN BYTE bufP[SC_DIV_BYTES_P];
    SYMCRYPT_ASYM_ALIGN BYTE bufScratch[SC_INT_DIV_SCRATCH_BYTES];
    BYTE                     qBytes[RSA_MAX_PRIME];

    SYMCRYPT_ERROR           scError = SYMCRYPT_NO_ERROR;

    if(cbModulus == 0 || cbModulus > MAX_RSA_KEY_BYTES)
        return SYMCRYPT_INVALID_ARGUMENT;

    if(cbPrimeP == 0 || cbPrimeP > RSA_MAX_PRIME)
        return SYMCRYPT_INVALID_ARGUMENT;

    // TPM private RSA values use fixed-width P and Q values, each half the modulus width.
    if(cbPrimeP * 2u != cbModulus)
        return SYMCRYPT_INVALID_ARGUMENT;

    if(pbPrimeQ == NULL)
    {
        if(cbPrimeQ != 0)
            return SYMCRYPT_INVALID_ARGUMENT;
    }
    else if(cbPrimeQ != cbPrimeP)
    {
        return SYMCRYPT_INVALID_ARGUMENT;
    }

    const UINT32  nBitsN   = (UINT32)cbModulus * 8u;
    const UINT32  nBitsP   = (UINT32)cbPrimeP * 8u;
    const UINT32  nDigitsN = SymCryptDigitsFromBits(nBitsN);
    const UINT32  nDigitsP = SymCryptDigitsFromBits(nBitsP);

    PSYMCRYPT_INT piN      = SymCryptIntCreate(bufN, sizeof(bufN), nDigitsN);
    pAssert(piN != NULL);
    PSYMCRYPT_INT piQ = SymCryptIntCreate(bufQ, sizeof(bufQ), nDigitsN);
    pAssert(piQ != NULL);
    PSYMCRYPT_INT piR = SymCryptIntCreate(bufR, sizeof(bufR), nDigitsP);
    pAssert(piR != NULL);
    PSYMCRYPT_DIVISOR pdP = SymCryptDivisorCreate(bufP, sizeof(bufP), nDigitsP);
    pAssert(pdP != NULL);

    scError = SymCryptIntSetValue(
        pbModulus, cbModulus, SYMCRYPT_NUMBER_FORMAT_MSB_FIRST, piN);
    if(scError != SYMCRYPT_NO_ERROR)
    {
        // SYMCRYPT_INVALID_ARGUMENT
        // SYMCRYPT_BUFFER_TOO_SMALL
        goto Exit;
    }

    scError = SymCryptIntSetValue(pbPrimeP,
                                  cbPrimeP,
                                  SYMCRYPT_NUMBER_FORMAT_MSB_FIRST,
                                  SymCryptIntFromDivisor(pdP));
    if(scError != SYMCRYPT_NO_ERROR)
    {
        // SYMCRYPT_INVALID_ARGUMENT
        // SYMCRYPT_BUFFER_TOO_SMALL
        goto Exit;
    }

    // Ensure the most significant bit of P is set.
    if(SymCryptIntBitsizeOfValue(SymCryptIntFromDivisor(pdP)) != nBitsP)
    {
        scError = SYMCRYPT_INVALID_ARGUMENT;
        goto Exit;
    }

    SymCryptIntToDivisor(SymCryptIntFromDivisor(pdP),
                         pdP,
                         1,
                         0,
                         bufScratch,
                         SYMCRYPT_SCRATCH_BYTES_FOR_INT_TO_DIVISOR(nDigitsP));

    SymCryptIntDivMod(piN,
                      pdP,
                      piQ,
                      piR,
                      bufScratch,
                      SYMCRYPT_SCRATCH_BYTES_FOR_INT_DIVMOD(nDigitsN, nDigitsP));

    // The remainder must be zero for P to divide N.
    if(SymCryptIntIsEqualUint32(piR, 0) == 0)
    {
        scError = SYMCRYPT_INVALID_ARGUMENT;
        goto Exit;
    }

    const UINT32 nBitsQ = SymCryptIntBitsizeOfValue(piQ);
    if(nBitsQ != nBitsP)
    {
        scError = SYMCRYPT_INVALID_ARGUMENT;
        goto Exit;
    }

    // Serialize Q.
    scError =
        SymCryptIntGetValue(piQ, qBytes, cbPrimeP, SYMCRYPT_NUMBER_FORMAT_MSB_FIRST);
    if(scError != SYMCRYPT_NO_ERROR)
    {
        // SYMCRYPT_INVALID_ARGUMENT
        // SYMCRYPT_BUFFER_TOO_SMALL
        goto Exit;
    }

    if(pbPrimeQ != NULL)
        MemoryCopy(pbPrimeQ, qBytes, (int)cbPrimeQ);

Exit:
    SymCryptWipeKnownSize(qBytes, sizeof(qBytes));
    SymCryptWipeKnownSize(bufN, sizeof(bufN));
    SymCryptWipeKnownSize(bufQ, sizeof(bufQ));
    SymCryptWipeKnownSize(bufR, sizeof(bufR));
    SymCryptWipeKnownSize(bufP, sizeof(bufP));
    SymCryptWipeKnownSize(bufScratch, sizeof(bufScratch));
    return scError;
}

//*** Sc_RsaBuildPublicKey()
// Build a public SymCrypt RSA key object. The caller releases the
// object with Sc_RsaReleaseKey().
//
//  Return Type: SYMCRYPT_ERROR
//      SYMCRYPT_NO_ERROR                   the key object was built
//      SYMCRYPT_INVALID_ARGUMENT           a public key value was rejected
//      SYMCRYPT_WRONG_KEY_SIZE             the modulus or size is not supported
//      SYMCRYPT_MEMORY_ALLOCATION_FAILURE  the SymCrypt key allocation failed
SYMCRYPT_ERROR Sc_RsaBuildPublicKey(PCBYTE            pbModulus,
                                    SIZE_T            cbModulus,
                                    UINT64            publicExponent,
                                    PSYMCRYPT_RSAKEY* pkOut)
{
    // The public exponent must be validated beforehand because SymCrypt sets it directly.
    pAssert(pkOut != NULL);
    pAssert(pbModulus != NULL);
    pAssert(publicExponent > 0);

    *pkOut                     = NULL;

    SYMCRYPT_RSA_PARAMS params = {0};
    params.nBitsOfModulus      = (UINT32)cbModulus * 8u;
    params.nPrimes             = 0;
    params.nPubExp             = 1;

    SYMCRYPT_ERROR scError     = SYMCRYPT_NO_ERROR;

    // The only expected error condition is a memory allocation failure.
    PSYMCRYPT_RSAKEY pk = SymCryptRsakeyAllocate(&params, 0);
    if(pk == NULL)
    {
        scError = SYMCRYPT_MEMORY_ALLOCATION_FAILURE;
        goto Exit;
    }

    scError = SymCryptRsakeySetValue(
        pbModulus,
        cbModulus,
        &publicExponent,
        1,
        NULL,
        NULL,
        0,
        SYMCRYPT_NUMBER_FORMAT_MSB_FIRST,
        SYMCRYPT_FLAG_RSAKEY_SIGN | SYMCRYPT_FLAG_RSAKEY_ENCRYPT,
        pk);
    if(scError != SYMCRYPT_NO_ERROR)
    {
        // SYMCRYPT_INVALID_ARGUMENT
        // SYMCRYPT_WRONG_KEY_SIZE
        // SYMCRYPT_MEMORY_ALLOCATION_FAILURE
        goto Exit;
    }

    *pkOut = pk;
    pk     = NULL;

Exit:
    Sc_RsaReleaseKey(&pk);
    return scError;
}

//*** Sc_RsaBuildPrivateKey()
// Build a transient private SymCrypt RSA key object. The second prime Q is
// recomputed from N and P, which also re-checks their binding. The caller
// releases the object with Sc_RsaReleaseKey().
//
//  Return Type: SYMCRYPT_ERROR
//      SYMCRYPT_NO_ERROR                   key object was built
//      SYMCRYPT_INVALID_ARGUMENT           stored prime is inconsistent
//      SYMCRYPT_BUFFER_TOO_SMALL           stored prime does not fit its width
//      SYMCRYPT_WRONG_KEY_SIZE             modulus size is not supported
//      SYMCRYPT_MEMORY_ALLOCATION_FAILURE  SymCrypt key allocation failed
SYMCRYPT_ERROR Sc_RsaBuildPrivateKey(PCBYTE            pbModulus,
                                     SIZE_T            cbModulus,
                                     UINT64            publicExponent,
                                     PCBYTE            pbPrimeP,
                                     SIZE_T            cbPrimeP,
                                     PSYMCRYPT_RSAKEY* pkOut)
{
    pAssert(pkOut != NULL);
    pAssert(publicExponent > 0);

    *pkOut = NULL;

    BYTE           Qbytes[RSA_MAX_PRIME];
    SYMCRYPT_ERROR scError = Sc_RsaRecoverPrime(
        pbModulus, cbModulus, pbPrimeP, cbPrimeP, Qbytes, cbPrimeP);
    if(scError != SYMCRYPT_NO_ERROR)
        goto Exit;

    PCBYTE              primes[2]     = {pbPrimeP, Qbytes};
    SIZE_T              primeSizes[2] = {cbPrimeP, cbPrimeP};

    SYMCRYPT_RSA_PARAMS params        = {0};
    params.nBitsOfModulus             = (UINT32)cbModulus * 8u;
    params.nPrimes                    = 2;
    params.nPubExp                    = 1;

    PSYMCRYPT_RSAKEY pk               = SymCryptRsakeyAllocate(&params, 0);
    if(pk == NULL)
    {
        scError = SYMCRYPT_MEMORY_ALLOCATION_FAILURE;
        goto Exit;
    }

    scError = SymCryptRsakeySetValue(
        pbModulus,
        cbModulus,
        &publicExponent,
        1,
        primes,
        primeSizes,
        2,
        SYMCRYPT_NUMBER_FORMAT_MSB_FIRST,
        SYMCRYPT_FLAG_RSAKEY_SIGN | SYMCRYPT_FLAG_RSAKEY_ENCRYPT,
        pk);
    if(scError != SYMCRYPT_NO_ERROR)
    {
        // SYMCRYPT_INVALID_ARGUMENT
        // SYMCRYPT_WRONG_KEY_SIZE
        // SYMCRYPT_MEMORY_ALLOCATION_FAILURE
        Sc_RsaReleaseKey(&pk);
        goto Exit;
    }

    *pkOut = pk;

Exit:
    SymCryptWipeKnownSize(Qbytes, sizeof(Qbytes));
    return scError;
}

//*** Sc_RsaReleaseKey()
// Free a SymCrypt RSA key object built by Sc_RsaBuildPublicKey()/
// Sc_RsaBuildPrivateKey().
void Sc_RsaReleaseKey(PSYMCRYPT_RSAKEY* pk)
{
    if(pk != NULL && *pk != NULL)
    {
        SymCryptRsakeyFree(*pk);
        *pk = NULL;
    }
}

#endif  // ALG_RSA
