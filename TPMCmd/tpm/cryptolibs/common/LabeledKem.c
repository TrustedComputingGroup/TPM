#include "Tpm.h"
#include "private/LabeledKem.h"

#if ALG_RSA
static TPM_RC SelectRsaLabeledKemScheme(TPMI_ALG_HASH     nameAlg,
                                        TPMT_RSA_SCHEME*  keyScheme,
                                        TPMT_RSA_DECRYPT* overrideScheme)
{
    // The encryption scheme is OAEP, where the hash algorithm is:
    // - The name alg, if the key's scheme is TPM_ALG_NULL.
    // - The scheme hash alg, otherwise.
    // This is an edge case that only exists for unrestricted decryption
    // keys, because restricted decryption keys must have scheme TPM_ALG_NULL.
    overrideScheme->scheme = TPM_ALG_OAEP;
    switch(keyScheme->scheme)
    {
        case TPM_ALG_NULL:
            overrideScheme->details.oaep.hashAlg = nameAlg;
            break;
        case TPM_ALG_OAEP:
            overrideScheme->details.oaep.hashAlg = keyScheme->details.oaep.hashAlg;
            break;
        default:
            // The scheme must be OAEP or NULL.
            return TPM_RC_SCHEME;
    }
    if(!CryptoHash_IsValidAlg(overrideScheme->details.oaep.hashAlg, FALSE))
    {
        return TPM_RC_SCHEME;
    }
    return TPM_RC_SUCCESS;
}

// See declaration in LabeledKem.h
TPM_RC LabeledKemRsa_Encapsulate(OBJECT*                 pub,
                                 TPMI_ALG_HASH           nameAlg,
                                 TPMT_RSA_SCHEME*        keyScheme,
                                 const TPM2B*            label,
                                 TPM2B_DATA*             outSharedSecret,
                                 TPM2B_ENCRYPTED_SECRET* outCiphertext)
{
    TPMT_RSA_DECRYPT overrideScheme;
    TPM_RC result = SelectRsaLabeledKemScheme(nameAlg, keyScheme, &overrideScheme);
    if(result != TPM_RC_SUCCESS)
    {
        return result;
    }

    // Create secret data from RNG.
    // The size of the data is always the size of the digest produoced
    // by the OAEP hash algorithm (which may be different from name
    // algorithm, see above).
    outSharedSecret->t.size =
        CryptoCommon_HashGetDigestSize(overrideScheme.details.oaep.hashAlg);
    CryptoRand_Generate(outSharedSecret->t.size, outSharedSecret->t.buffer);

    return LabeledKemRsa_Internal_EncapsulateDerandomized(
        pub, &overrideScheme, label, outSharedSecret, outCiphertext);
}

// See declaration in LabeledKem.h
TPM_RC LabeledKemRsa_Decapsulate(OBJECT*                 priv,
                                 TPMI_ALG_HASH           nameAlg,
                                 TPMT_RSA_SCHEME*        keyScheme,
                                 const TPM2B*            label,
                                 TPM2B_ENCRYPTED_SECRET* ciphertext,
                                 TPM2B_DATA*             outSharedSecret)
{
    TPMT_RSA_DECRYPT overrideScheme;
    TPM_RC result = SelectRsaLabeledKemScheme(nameAlg, keyScheme, &overrideScheme);
    if(result != TPM_RC_SUCCESS)
    {
        return result;
    }

    UINT16 digestSize =
        CryptoCommon_HashGetDigestSize(overrideScheme.details.oaep.hashAlg);
    if(digestSize == 0)
    {
        return TPM_RC_SCHEME;
    }

    // Set the output buffer capacity
    outSharedSecret->t.size = sizeof(outSharedSecret->t.buffer);

    // Decrypt seed by RSA OAEP
    result = CryptoRsa_Decrypt(
        &outSharedSecret->b, &ciphertext->b, priv, &overrideScheme, label);
    if(result != TPM_RC_SUCCESS)
    {
        return result;
    }
    if(outSharedSecret->t.size > digestSize)
    {
        return TPM_RC_VALUE;
    }
    return TPM_RC_SUCCESS;
}

// See declaration in LabeledKem.h
TPM_RC LabeledKemRsa_Internal_EncapsulateDerandomized(
    OBJECT*                 pub,
    TPMT_RSA_DECRYPT*       overrideScheme,
    const TPM2B*            label,
    TPM2B_DATA*             sharedSecret,
    TPM2B_ENCRYPTED_SECRET* outCiphertext)
{
    // 185TODO: OAEP salt needs to be plumbed into this function and through
    // the RSA crypto interface, otherwise this function is only partly
    // derandomized.

    // Encrypt the data by RSA OAEP into encrypted secret
    return CryptoRsa_Encrypt((TPM2B_PUBLIC_KEY_RSA*)outCiphertext,
                             &sharedSecret->b,
                             pub,
                             overrideScheme,
                             label,
                             NULL);
}
#endif  // ALG_RSA

// See declaration in LabeledKem.h
#if ALG_ECC
TPM_RC LabeledKemEcc_Encapsulate(OBJECT*                 pub,
                                 TPMI_ECC_CURVE          curveID,
                                 TPMI_ALG_HASH           nameAlg,
                                 const TPM2B*            label,
                                 TPM2B_DATA*             outSharedSecret,
                                 TPM2B_ENCRYPTED_SECRET* outCiphertext)
{
    TPMS_ECC_POINT      ephemeralPub;
    TPM2B_ECC_PARAMETER ephemeralPriv;

    if(!CryptoHash_IsValidAlg(nameAlg, FALSE))
    {
        return TPM_RC_HASH;
    }

    // Call crypto engine to create an auxiliary ECC key
    // We assume crypt engine initialization should always succeed.
    // Otherwise, TPM should go to failure mode.
    CryptoEcc_NewKeyPair(&ephemeralPub, &ephemeralPriv, curveID);

    return LabeledKemEcc_Internal_EncapsulateDerandomized(pub,
                                                          curveID,
                                                          nameAlg,
                                                          label,
                                                          &ephemeralPub,
                                                          &ephemeralPriv,
                                                          outSharedSecret,
                                                          outCiphertext);
}

// See declaration in LabeledKem.h
TPM_RC LabeledKemEcc_Decapsulate(OBJECT*                 priv,
                                 TPMI_ECC_CURVE          curveID,
                                 TPMI_ALG_HASH           nameAlg,
                                 const TPM2B*            label,
                                 TPM2B_ENCRYPTED_SECRET* ciphertext,
                                 TPM2B_DATA*             outSharedSecret)
{
    TPMS_ECC_POINT ephemeralPublic;
    TPMS_ECC_POINT sharedSecretPoint;
    BYTE*          buffer = ciphertext->t.secret;
    INT32          size   = ciphertext->t.size;

    if(!CryptoHash_IsValidAlg(nameAlg, FALSE))
    {
        return TPM_RC_HASH;
    }

    // Retrieve ECC point from secret buffer
    TPM_RC result = TPMS_ECC_POINT_Unmarshal(&ephemeralPublic, &buffer, &size);
    if(result != TPM_RC_SUCCESS)
    {
        return result;
    }

    result = CryptoEcc_PointMultiply(&sharedSecretPoint,
                                     curveID,
                                     &ephemeralPublic,
                                     &priv->sensitive.sensitive.ecc);
    if(result != TPM_RC_SUCCESS)
    {
        return result;
    }

    // Set the size of the shared secret to be the size of the digest produced by the nameAlg.
    outSharedSecret->t.size = CryptoCommon_HashGetDigestSize(nameAlg);

    // The secret value is computed from Z using KDFe as:
    // secret := KDFe(HashID, Z, Use, PartyUInfo, PartyVInfo, bits)
    // Where:
    //  HashID -- the nameAlg of the decrypt key
    //  Z --  the x coordinate (Px) of the product (P) of the point
    //        (Q) of the secret and the private x coordinate (de,V)
    //        of the decryption key
    //  Use -- a null-terminated string containing "SECRET"
    //  PartyUInfo -- the x coordinate of the point in the secret
    //              (Qe,U )
    //  PartyVInfo -- the x coordinate of the public key (Qs,V )
    //  bits -- the number of bits in the digest of HashID
    // Retrieve seed from KDFe
    CryptoKdf_KDFe(nameAlg,
                   &sharedSecretPoint.x.b,
                   label,
                   &ephemeralPublic.x.b,
                   &priv->publicArea.unique.ecc.x.b,
                   outSharedSecret->t.size * 8,
                   outSharedSecret->t.buffer);
    return TPM_RC_SUCCESS;
}

// See declaration in LabeledKem.h
TPM_RC LabeledKemEcc_Internal_EncapsulateDerandomized(
    OBJECT*                 pub,
    TPMI_ECC_CURVE          curveID,
    TPMI_ALG_HASH           nameAlg,
    const TPM2B*            label,
    TPMS_ECC_POINT*         ephemeralPub,
    TPM2B_ECC_PARAMETER*    ephemeralPriv,
    TPM2B_DATA*             outSharedSecret,
    TPM2B_ENCRYPTED_SECRET* outCiphertext)
{
    if(!CryptoHash_IsValidAlg(nameAlg, FALSE))
    {
        return TPM_RC_HASH;
    }

    if(!CryptoEcc_IsPointOnCurve(curveID, &pub->publicArea.unique.ecc))
    {
        return TPM_RC_KEY;
    }

    TPMS_ECC_POINT sharedSecretPoint;

    // Marshal ECC public to secret structure. This will be used by the
    // recipient to decrypt the secret with their private key.
    BYTE* buffer     = outCiphertext->t.secret;
    INT32 bufferSize = sizeof(outCiphertext->t.secret);
    TPMS_ECC_POINT_Marshal(ephemeralPub, &buffer, &bufferSize);
    outCiphertext->t.size = (UINT16)(sizeof(outCiphertext->t.secret) - bufferSize);

    // Compute ECDH shared secret which is R = [d]Q where d is the
    // private part of the ephemeral key and Q is the public part of a
    // TPM key. TPM_RC_KEY error return from CryptComputeECDHSecret
    // because the auxiliary ECC key is just created according to the
    // parameters of input ECC encrypt key.
    if(CryptoEcc_PointMultiply(
           &sharedSecretPoint, curveID, &pub->publicArea.unique.ecc, ephemeralPriv)
       != TPM_RC_SUCCESS)
    {
        return TPM_RC_KEY;
    }

    // Set the size of the shared secret to be the size of the digest produced by the nameAlg.
    outSharedSecret->t.size = CryptoCommon_HashGetDigestSize(nameAlg);

    // The secret value is computed from Z using KDFe as:
    // secret := KDFe(HashID, Z, Use, PartyUInfo, PartyVInfo, bits)
    // Where:
    //  HashID  the nameAlg of the decrypt key
    //  Z   the x coordinate (Px) of the product (P) of the point
    //      (Q) of the secret and the private x coordinate (de,V)
    //      of the decryption key
    //  Use a null-terminated string containing "SECRET"
    //  PartyUInfo  the x coordinate of the point in the secret
    //              (Qe,U )
    //  PartyVInfo  the x coordinate of the public key (Qs,V )
    //  bits    the number of bits in the digest of HashID
    // Retrieve seed from KDFe
    CryptoKdf_KDFe(nameAlg,
                   &sharedSecretPoint.x.b,
                   label,
                   &ephemeralPub->x.b,
                   &pub->publicArea.unique.ecc.x.b,
                   outSharedSecret->t.size * 8,
                   outSharedSecret->t.buffer);
    return TPM_RC_SUCCESS;
}
#endif  // ALG_ECC

// See declaration in LabeledKem.h
#if ALG_MLKEM
TPM_RC LabeledKemMlkem_Encapsulate(TPM2B_PUBLIC_KEY_MLKEM* pub,
                                   TPMI_MLKEM_PARMS        parms,
                                   TPMI_ALG_HASH           nameAlg,
                                   const TPM2B*            label,
                                   TPM2B_DATA*             outSharedSecret,
                                   TPM2B_ENCRYPTED_SECRET* outCiphertext)
{
    TPM2B_SHARED_SECRET entropy;

    if(!CryptoHash_IsValidAlg(nameAlg, FALSE))
    {
        return TPM_RC_HASH;
    }
    // Get the entropy we're going to use to generate the key.
    // Generate it in-place into the sensitive structure.
    CryptoRand_DRBG_Generate(NULL, &entropy.t.buffer[0], 32);
    // CryptoRand_DRBG_Generate can enter failure mode, so we have to check here.
    if(_plat__InFailureMode())
    {
        FAIL_RC(TPM_RC_FAILURE);
    }
    entropy.t.size = 32;

    return LabeledKemMlkem_Internal_EncapsulateDerandomized(
        pub, parms, nameAlg, label, &entropy.b, outSharedSecret, outCiphertext);
}

// See declaration in LabeledKem.h
TPM_RC LabeledKemMlkem_Decapsulate(TPM2B_PRIVATE_KEY_MLKEM* priv,
                                   TPM2B_PUBLIC_KEY_MLKEM*  pub,
                                   TPMI_MLKEM_PARMS         parms,
                                   TPMI_ALG_HASH            nameAlg,
                                   const TPM2B*             label,
                                   TPM2B_ENCRYPTED_SECRET*  ciphertext,
                                   TPM2B_DATA*              outSharedSecret)
{
    TPM2B_SHARED_SECRET sharedSecret;
    // Unfortunately, TPM2B_KEM_CIPHERTEXT (used by the ML-KEM interface) and
    // TPM2B_ENCRYPTED_SECRET (used by Labeled KEM) are slightly different
    // types.
    // Under the hood, they are just byte buffers, so it is safe to alias one
    // for the other after some static size checks.
    // This avoids adding a second large ciphertext onto the stack in this function.
    TPM_STATIC_ASSERT(sizeof(TPM2B_KEM_CIPHERTEXT) <= sizeof(TPM2B_ENCRYPTED_SECRET));
    TPM2B_KEM_CIPHERTEXT* kemCT = (TPM2B_KEM_CIPHERTEXT*)ciphertext;

    if(!CryptoHash_IsValidAlg(nameAlg, FALSE))
    {
        return TPM_RC_HASH;
    }

    TPM_RC result = CryptoMlkem_Decapsulate(parms, priv, kemCT, &sharedSecret);
    if(result != TPM_RC_SUCCESS)
    {
        return result;
    }

    // Set the size of the shared secret to be the size of the digest produced by the nameAlg.
    outSharedSecret->t.size = CryptoCommon_HashGetDigestSize(nameAlg);

    // The secret value is computed from the shared secret using KDFa:
    //  HashID      the nameAlg of the encrypt key
    //  key         the ML-KEM shared secret
    //  label       a null-terminated string containing the label
    //  contextU    the ML-KEM ciphertext
    //  contextV    the ML-KEM encapsulation (public) key
    //  bits        the number of bits in the digest of HashID
    CryptoKdf_KDFa(nameAlg,
                   &sharedSecret.b,
                   label,
                   &kemCT->b,
                   &pub->b,
                   outSharedSecret->t.size * 8,
                   outSharedSecret->t.buffer,
                   NULL,
                   FALSE);
    MemorySet(&sharedSecret, 0, sizeof(sharedSecret));
    return TPM_RC_SUCCESS;
}

// See declaration in LabeledKem.h
TPM_RC LabeledKemMlkem_Internal_EncapsulateDerandomized(
    TPM2B_PUBLIC_KEY_MLKEM* pub,
    TPMI_MLKEM_PARMS        parms,
    TPMI_ALG_HASH           nameAlg,
    const TPM2B*            label,
    TPM2B*                  randomness,
    TPM2B_DATA*             outSharedSecret,
    TPM2B_ENCRYPTED_SECRET* outCiphertext)
{
    TPM2B_SHARED_SECRET sharedSecret;
    // Unfortunately, TPM2B_KEM_CIPHERTEXT (used by the ML-KEM interface) and
    // TPM2B_ENCRYPTED_SECRET (used by Labeled KEM) are slightly different
    // types.
    // Under the hood, they are just byte buffers, so it is safe to alias one
    // for the other after some static size checks.
    // This avoids adding a second large ciphertext onto the stack in this function.
    TPM_STATIC_ASSERT(sizeof(TPM2B_KEM_CIPHERTEXT) <= sizeof(TPM2B_ENCRYPTED_SECRET));
    TPM2B_KEM_CIPHERTEXT* kemCT = (TPM2B_KEM_CIPHERTEXT*)outCiphertext;

    if(!CryptoHash_IsValidAlg(nameAlg, FALSE))
    {
        return TPM_RC_HASH;
    }

    // The ML-KEM encapsulation produces both the value that the holder
    // of the private key needs in order to recover the shared secret
    // (the ciphertext) and the shared secret itself.
    TPM_RC result = CryptoMlkem_Internal_EncapsulateDerandomized(
        parms, pub, randomness, kemCT, &sharedSecret);
    if(result != TPM_RC_SUCCESS)
    {
        return result;
    }

    // Set the size of the shared secret to be the size of the digest produced by the nameAlg.
    outSharedSecret->t.size = CryptoCommon_HashGetDigestSize(nameAlg);

    // The secret value is computed from the shared secret using KDFa:
    //  HashID      the nameAlg of the encrypt key
    //  key         the ML-KEM shared secret
    //  label       a null-terminated string containing the label
    //  contextU    the ML-KEM ciphertext
    //  contextV    the ML-KEM encapsulation (public) key
    //  bits        the number of bits in the digest of HashID
    CryptoKdf_KDFa(nameAlg,
                   &sharedSecret.b,
                   label,
                   &kemCT->b,
                   &pub->b,
                   outSharedSecret->t.size * 8,
                   outSharedSecret->t.buffer,
                   NULL,
                   FALSE);
    MemorySet(&sharedSecret, 0, sizeof(sharedSecret));
    return TPM_RC_SUCCESS;
}
#endif  // ALG_MLKEM
