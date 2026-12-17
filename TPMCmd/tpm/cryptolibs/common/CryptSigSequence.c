#include "Tpm.h"
#include "Marshal.h"
#include "CryptoUtil.h"
#include "CryptSigSequence.h"

// See declaration in CryptSigSequence.h
TPM_RC CryptoCommon_SignSequenceBegin(
    SIGNATURE_SEQUENCE* sequence,  // IN/OUT: the running sequence state
    OBJECT*             key,       // IN: key being used for signing
    TPM2B*              context    // IN: context (if applicable to algorithm)
)
{
    TPM_RC result = TPM_RC_SUCCESS;

    pAssert_RC(sequence != NULL && key != NULL);

    MemorySet(sequence, 0, sizeof(*sequence));

    sequence->keyName = key->name;
    sequence->alg     = key->publicArea.type;
    sequence->safe    = MESSAGE_STATE_NEW;

    if(!IS_ATTRIBUTE(key->publicArea.objectAttributes, TPMA_OBJECT, sign))
    {
        // The key is not a signing key.
        return TPM_RC_ATTRIBUTES;
    }
    if(IS_ATTRIBUTE(key->publicArea.objectAttributes, TPMA_OBJECT, x509sign))
    {
        // The key can only sign X.509 structures.
        return TPM_RC_ATTRIBUTES;
    }

    switch(key->publicArea.type)
    {
        case TPM_ALG_KEYEDHASH:
        {
            if(context != NULL && context->size > 0)
            {
                // Context is not supported.
                return TPM_RC_VALUE;
            }

            // The key must be an HMAC key.
            if(key->publicArea.parameters.keyedHashDetail.scheme.scheme
               != TPM_ALG_HMAC)
            {
                return TPM_RC_SCHEME;
            }

            sequence->alg = TPM_ALG_HMAC;
            if(CryptoCommon_HmacStart2B(&sequence->state.hmac,
                                        key->publicArea.parameters.keyedHashDetail
                                            .scheme.details.hmac.hashAlg,
                                        &key->sensitive.sensitive.bits.b)
               == 0)
            {
                FAIL_RC(TPM_RC_FAILURE);
            }
            break;
        }
#if ALG_RSA
        case TPM_ALG_RSA:
        {
            if(context != NULL && context->size > 0)
            {
                // Context is not supported.
                return TPM_RC_VALUE;
            }

            TPMT_SIG_SCHEME scheme = {
                .scheme = TPM_ALG_NULL,
            };
            if(!CryptoCommon_SelectSignScheme(key, &scheme))
            {
                return TPM_RC_SCHEME;
            }
            if(scheme.scheme != TPM_ALG_RSASSA && scheme.scheme != TPM_ALG_RSAPSS)
            {
                // Only RSASSA and PSS are supported.
                return TPM_RC_SCHEME;
            }

            if(CryptoHash_HashStart(&sequence->state.rsa,
                                    CryptoCommon_GetSignSchemeHashAlg(&scheme))
               == 0)
            {
                FAIL_RC(TPM_RC_FAILURE);
            }
            break;
        }
#endif  // ALG_RSA
#if ALG_ECC
        case TPM_ALG_ECC:
        {
            if(context != NULL && context->size > 0)
            {
                // Context is not supported.
                return TPM_RC_VALUE;
            }

            TPMT_SIG_SCHEME scheme = {
                .scheme = TPM_ALG_NULL,
            };
            if(!CryptoCommon_SelectSignScheme(key, &scheme))
            {
                return TPM_RC_SCHEME;
            }
            if(scheme.scheme != TPM_ALG_ECDSA && scheme.scheme != TPM_ALG_ECSCHNORR)
            {
                // Only ECDSA and Schnorr are supported.
                return TPM_RC_SCHEME;
            }

            if(CryptoHash_HashStart(&sequence->state.ecc,
                                    CryptoCommon_GetSignSchemeHashAlg(&scheme))
               == 0)
            {
                FAIL_RC(TPM_RC_FAILURE);
            }
            break;
        }
#endif  // ALG_ECC
#if ALG_MLDSA
        case TPM_ALG_MLDSA:
        {
            sequence->state.mldsa = CryptoMldsa_SignSequenceInit();
            result                = CryptoMldsa_SignSequenceStart(
                key->publicArea.parameters.mldsaDetail.parameterSet,
                &key->publicArea.unique.mldsa,
                &key->sensitive.sensitive.mldsa,
                context,
                &sequence->state.mldsa);
            if(result != TPM_RC_SUCCESS)
            {
                // 185TODO: get rid of the need for this
                CryptoMldsa_SignSequenceFree(&sequence->state.mldsa);
            }
            break;
        }
#endif  // ALG_MLDSA
        default:
            return TPM_RC_SCHEME;
    }

    return result;
}

// See declaration in CryptSigSequence.h
void CryptoCommon_SignSequenceFree(
    SIGNATURE_SEQUENCE* sequence  // IN/OUT: the running sequence state
)
{
    pAssert_VOID_OK(sequence != NULL);

#if ALG_MLDSA
    if(sequence->alg == TPM_ALG_MLDSA)
    {
        CryptoMldsa_SignSequenceFree(&sequence->state.mldsa);
    }
#endif  // ALG_MLDSA
    MemorySet(sequence, 0, sizeof(*sequence));
}

// See declaration in CryptSigSequence.h
TPM_RC CryptoCommon_SignSequenceBeginInternalAttestationMessage(
    SIGNATURE_SEQUENCE* sequence,  // IN/OUT: the running sequence state
    OBJECT*             key,       // IN: key being used for signing
    TPM2B*              context    // IN: context (if applicable to algorithm)
)
{
    TPM_RC result = CryptoCommon_SignSequenceBegin(sequence, key, context);
    if(result != TPM_RC_SUCCESS)
    {
        return result;
    }

    // Override the safety state: straight to "safe".
    sequence->safe = MESSAGE_STATE_SAFE_FOR_RESTRICTED;
    return TPM_RC_SUCCESS;
}

// See declaration in CryptSigSequence.h
TPM_RC CryptoCommon_SignSequenceExport(
    SIGNATURE_SEQUENCE*          sequence,  // IN: the running sequence state
    EXPORTED_SIGNATURE_SEQUENCE* exported   // OUT: the exported sequence
)
{
    pAssert_RC(sequence != NULL && exported != NULL);

    MemorySet(exported, 0, sizeof(*exported));

    exported->alg     = sequence->alg;
    exported->safe    = sequence->safe;
    exported->keyName = sequence->keyName;

    switch(sequence->alg)
    {
        case TPM_ALG_HMAC:
            CryptoHash_ExportHmacState(&sequence->state.hmac, &exported->state.hmac);
            return TPM_RC_SUCCESS;
#if ALG_RSA
        case TPM_ALG_RSA:
            CryptoHash_ExportState(&sequence->state.rsa, &exported->state.rsa);
            return TPM_RC_SUCCESS;
#endif  // ALG_RSA
#if ALG_ECC
        case TPM_ALG_ECC:
            CryptoHash_ExportState(&sequence->state.ecc, &exported->state.ecc);
            return TPM_RC_SUCCESS;
#endif  // ALG_ECC
#if ALG_MLDSA
        case TPM_ALG_MLDSA:
            CryptoMldsa_SignSequenceExport(&sequence->state.mldsa,
                                           &exported->state.mldsa);
            return TPM_RC_SUCCESS;
#endif  // ALG_MLDSA
        default:
            return TPM_RC_SCHEME;
    }
}

// See declaration in CryptSigSequence.h
TPM_RC CryptoCommon_SignSequenceImport(
    EXPORTED_SIGNATURE_SEQUENCE* exported,  // IN: the sequence to import
    SIGNATURE_SEQUENCE*          sequence   // OUT: the running sequence state
)
{
    TPM_RC result = TPM_RC_SUCCESS;

    pAssert_RC(exported != NULL && sequence != NULL);

    MemorySet(sequence, 0, sizeof(*sequence));

    sequence->alg     = exported->alg;
    sequence->safe    = exported->safe;
    sequence->keyName = exported->keyName;

    switch(exported->alg)
    {
        case TPM_ALG_HMAC:
            CryptoHash_ImportHmacState(&sequence->state.hmac, &exported->state.hmac);
            break;
#if ALG_RSA
        case TPM_ALG_RSA:
            CryptoHash_ImportState(&sequence->state.rsa, &exported->state.rsa);
            break;
#endif  // ALG_RSA
#if ALG_ECC
        case TPM_ALG_ECC:
            CryptoHash_ImportState(&sequence->state.ecc, &exported->state.ecc);
            break;
#endif  // ALG_ECC
#if ALG_MLDSA
        case TPM_ALG_MLDSA:
            sequence->state.mldsa = CryptoMldsa_SignSequenceInit();
            result = CryptoMldsa_SignSequenceImport(&exported->state.mldsa,
                                                    &sequence->state.mldsa);
            if(result != TPM_RC_SUCCESS)
            {
                // 185TODO: get rid of the need for this
                CryptoMldsa_SignSequenceFree(&sequence->state.mldsa);
            }
            break;
#endif  // ALG_MLDSA
        default:
            return TPM_RC_SCHEME;
    }

    return result;
}

// See declaration in CryptSigSequence.h
TPM_RC CryptoCommon_SignSequenceUpdate2B(
    SIGNATURE_SEQUENCE* sequence,  // IN/OUT: the running sequence state
    TPM2B*              bIn        // IN: 2B containing the data
)
{
    pAssert_RC(sequence != NULL && bIn != NULL);

    // If this is the first time the sequence is being updated, check the safety state.
    if(sequence->safe == MESSAGE_STATE_NEW)
    {
        sequence->safe = CryptoCommon_TicketIsSafe((TPM2B*)bIn)
                             ? MESSAGE_STATE_SAFE_FOR_RESTRICTED
                             : MESSAGE_STATE_UNSAFE_FOR_RESTRICTED;
    }

    switch(sequence->alg)
    {
        case TPM_ALG_HMAC:
            CryptoCommon_DigestUpdate2B(&sequence->state.hmac.hashState, bIn);
            return TPM_RC_SUCCESS;
#if ALG_RSA
        case TPM_ALG_RSA:
            CryptoCommon_DigestUpdate2B(&sequence->state.rsa, bIn);
            return TPM_RC_SUCCESS;
#endif  // ALG_RSA
#if ALG_ECC
        case TPM_ALG_ECC:
            CryptoCommon_DigestUpdate2B(&sequence->state.ecc, bIn);
            return TPM_RC_SUCCESS;
#endif  // ALG_ECC
#if ALG_MLDSA
        case TPM_ALG_MLDSA:
            return CryptoMldsa_SignSequenceUpdate(&sequence->state.mldsa, bIn);
#endif  // ALG_MLDSA
        default:
            return TPM_RC_SCHEME;
    }
}

// See declaration in CryptSigSequence.h
TPM_RC CryptoCommon_SignSequenceFinish(
    SIGNATURE_SEQUENCE* sequence,  // IN/OUT: the running sequence state
    OBJECT*             key,       // IN: key being used for signing
    TPMT_SIGNATURE*     sig        // OUT: Completed signature
)
{
    TPM2B_DIGEST digest;
    TPM_RC       result = TPM_RC_SCHEME;

    pAssert_RC(sequence != NULL && key != NULL && sig != NULL);

    if(!MemoryEqual2B(&sequence->keyName.b, &key->name.b))
    {
#if ALG_MLDSA
        if(sequence->alg == TPM_ALG_MLDSA)
        {
            // 185TODO: get rid of the need for this
            CryptoMldsa_SignSequenceFree(&sequence->state.mldsa);
        }
#endif  // ALG_MLDSA
        return TPM_RC_SIGN_CONTEXT_KEY;
    }

    if(IS_ATTRIBUTE(key->publicArea.objectAttributes, TPMA_OBJECT, restricted)
       && sequence->safe != MESSAGE_STATE_NEW
       && sequence->safe != MESSAGE_STATE_SAFE_FOR_RESTRICTED)
    {
#if ALG_MLDSA
        if(sequence->alg == TPM_ALG_MLDSA)
        {
            // 185TODO: get rid of the need for this
            CryptoMldsa_SignSequenceFree(&sequence->state.mldsa);
        }
#endif  // ALG_MLDSA
        return TPM_RC_VALUE;
    }

    switch(sequence->alg)
    {
        case TPM_ALG_HMAC:
        {
            // We checked that this key's scheme is HMAC when we created the sequence.
            TPMI_ALG_HASH hashAlg = key->publicArea.parameters.keyedHashDetail.scheme
                                        .details.hmac.hashAlg;
            sig->sigAlg                 = TPM_ALG_HMAC;
            sig->signature.hmac.hashAlg = hashAlg;
            CryptoHash_HmacEnd(&sequence->state.hmac,
                               CryptoCommon_HashGetDigestSize(hashAlg),
                               (BYTE*)&sig->signature.hmac.digest);
            result = TPM_RC_SUCCESS;
            break;
        }
#if ALG_RSA
        case TPM_ALG_RSA:
        {
            // We checked the key's scheme when we created the sequence.
            TPMT_SIG_SCHEME scheme = {
                .scheme = TPM_ALG_NULL,
            };
            if(!CryptoCommon_SelectSignScheme(key, &scheme))
            {
                return TPM_RC_SCHEME;
            }
            digest.t.size = CryptoHash_HashEnd(
                &sequence->state.rsa, sizeof(digest.t.buffer), digest.t.buffer);
            result = CryptoCommon_SignDigest(key, &scheme, &digest, NULL, sig);
            break;
        }
#endif  // ALG_RSA
#if ALG_ECC
        case TPM_ALG_ECC:
        {
            // We checked the key's scheme when we created the sequence.
            TPMT_SIG_SCHEME scheme = {
                .scheme = TPM_ALG_NULL,
            };
            if(!CryptoCommon_SelectSignScheme(key, &scheme))
            {
                return TPM_RC_SCHEME;
            }
            digest.t.size = CryptoHash_HashEnd(
                &sequence->state.ecc, sizeof(digest.t.buffer), digest.t.buffer);
            result = CryptoCommon_SignDigest(key, &scheme, &digest, NULL, sig);
            break;
        }
#endif  // ALG_ECC
#if ALG_MLDSA
        case TPM_ALG_MLDSA:
        {
            sig->sigAlg = TPM_ALG_MLDSA;
            result      = CryptoMldsa_SignSequenceComplete(
                key->publicArea.parameters.mldsaDetail.parameterSet,
                &key->publicArea.unique.mldsa,
                &key->sensitive.sensitive.mldsa,
                &sequence->state.mldsa,
                NULL,
                &sig->signature.mldsa);
            // 185TODO: get rid of the need for this
            CryptoMldsa_SignSequenceFree(&sequence->state.mldsa);
            break;
        }
#endif  // ALG_MLDSA
        default:
            result = TPM_RC_SCHEME;
            break;
    }

    return result;
}

// See declaration in CryptSigSequence.h
TPM_RC CryptoCommon_VerifySequenceBegin(
    VERIFICATION_SEQUENCE* sequence,  // IN/OUT: the running sequence state
    OBJECT*                key,       // IN: key being used for verification
    TPM2B*                 context    // IN: context (if applicable to algorithm)
)
{
    TPM_RC result = TPM_RC_SUCCESS;

    pAssert_RC(sequence != NULL && key != NULL);

    MemorySet(sequence, 0, sizeof(*sequence));

    sequence->keyName = key->name;
    sequence->alg     = key->publicArea.type;

    // Initialize the verification ticket that we'll update with each chunk of data.
    if(key->hierarchy == TPM_RH_NULL || key->publicArea.nameAlg == TPM_ALG_NULL)
    {
        // If the hierarchy is NULL, or if the key's nameAlg is NULL, we won't
        // be producing a ticket.
        MemorySet(&sequence->ticketState, 0, sizeof(sequence->ticketState));
        sequence->ticketState.hashState.hashAlg = TPM_ALG_NULL;
    }
    else
    {
        result = CryptoCommon_TicketMessageVerifiedBegin(key->hierarchy,
                                                         &sequence->ticketState);
        if(result != TPM_RC_SUCCESS)
        {
            return result;
        }
    }

    switch(key->publicArea.type)
    {
        case TPM_ALG_KEYEDHASH:
        {
            if(context != NULL && context->size > 0)
            {
                // Context is not supported.
                return TPM_RC_VALUE;
            }

            // The key must be an HMAC key.
            if(key->publicArea.parameters.keyedHashDetail.scheme.scheme
               != TPM_ALG_HMAC)
            {
                return TPM_RC_SCHEME;
            }

            sequence->alg = TPM_ALG_HMAC;
            if(CryptoCommon_HmacStart2B(&sequence->state.hmac,
                                        key->publicArea.parameters.keyedHashDetail
                                            .scheme.details.hmac.hashAlg,
                                        &key->sensitive.sensitive.bits.b)
               == 0)
            {
                FAIL_RC(TPM_RC_FAILURE);
            }
            break;
        }
#if ALG_RSA
        case TPM_ALG_RSA:
        {
            if(context != NULL && context->size > 0)
            {
                // Context is not supported.
                return TPM_RC_VALUE;
            }

            TPMT_SIG_SCHEME scheme = {
                .scheme = TPM_ALG_NULL,
            };
            if(!CryptoCommon_SelectSignScheme(key, &scheme))
            {
                return TPM_RC_SCHEME;
            }
            if(scheme.scheme != TPM_ALG_RSASSA && scheme.scheme != TPM_ALG_RSAPSS)
            {
                // Only RSASSA and PSS are supported.
                return TPM_RC_SCHEME;
            }

            if(CryptoHash_HashStart(&sequence->state.rsa,
                                    CryptoCommon_GetSignSchemeHashAlg(&scheme))
               == 0)
            {
                FAIL_RC(TPM_RC_FAILURE);
            }
            break;
        }
#endif  // ALG_RSA
#if ALG_ECC
        case TPM_ALG_ECC:
        {
            if(context != NULL && context->size > 0)
            {
                // Context is not supported.
                return TPM_RC_VALUE;
            }

            TPMT_SIG_SCHEME scheme = {
                .scheme = TPM_ALG_NULL,
            };
            if(!CryptoCommon_SelectSignScheme(key, &scheme))
            {
                return TPM_RC_SCHEME;
            }
            if(scheme.scheme != TPM_ALG_ECDSA && scheme.scheme != TPM_ALG_ECSCHNORR)
            {
                // Only ECDSA and Schnorr are supported.
                return TPM_RC_SCHEME;
            }

            if(CryptoHash_HashStart(&sequence->state.ecc,
                                    CryptoCommon_GetSignSchemeHashAlg(&scheme))
               == 0)
            {
                FAIL_RC(TPM_RC_FAILURE);
            }
            break;
        }
#endif  // ALG_ECC
#if ALG_MLDSA
        case TPM_ALG_MLDSA:
        {
            sequence->state.mldsa = CryptoMldsa_VerifySequenceInit();
            result                = CryptoMldsa_VerifySequenceStart(
                key->publicArea.parameters.mldsaDetail.parameterSet,
                &key->publicArea.unique.mldsa,
                context,
                &sequence->state.mldsa);
            if(result != TPM_RC_SUCCESS)
            {
                // 185TODO: get rid of the need for this
                CryptoMldsa_VerifySequenceFree(&sequence->state.mldsa);
            }
            break;
        }
#endif  // ALG_MLDSA
        default:
            return TPM_RC_SCHEME;
    }

    return result;
}

// See declaration in CryptSigSequence.h
TPM_RC CryptoCommon_VerifySequenceExport(
    VERIFICATION_SEQUENCE*          sequence,  // IN: the running sequence state
    EXPORTED_VERIFICATION_SEQUENCE* exported   // OUT: the exported sequence
)
{
    pAssert_RC(sequence != NULL && exported != NULL);

    MemorySet(exported, 0, sizeof(*exported));

    exported->alg     = sequence->alg;
    exported->keyName = sequence->keyName;

    switch(sequence->alg)
    {
        case TPM_ALG_HMAC:
            CryptoHash_ExportHmacState(&sequence->state.hmac, &exported->state.hmac);
            break;
#if ALG_RSA
        case TPM_ALG_RSA:
            CryptoHash_ExportState(&sequence->state.rsa, &exported->state.rsa);
            break;
#endif  // ALG_RSA
#if ALG_ECC
        case TPM_ALG_ECC:
            CryptoHash_ExportState(&sequence->state.ecc, &exported->state.ecc);
            break;
#endif  // ALG_ECC
#if ALG_MLDSA
        case TPM_ALG_MLDSA:
            CryptoMldsa_VerifySequenceExport(&sequence->state.mldsa,
                                             &exported->state.mldsa);
            break;
#endif  // ALG_MLDSA
        default:
            return TPM_RC_SCHEME;
    }

    CryptoHash_ExportHmacState(&sequence->ticketState, &exported->ticketState);

    return TPM_RC_SUCCESS;
}

// See declaration in CryptSigSequence.h
TPM_RC CryptoCommon_VerifySequenceImport(
    EXPORTED_VERIFICATION_SEQUENCE* exported,  // IN: the sequence to import
    VERIFICATION_SEQUENCE*          sequence   // OUT: the running sequence state
)
{
    TPM_RC result = TPM_RC_SUCCESS;

    pAssert_RC(exported != NULL && sequence != NULL);

    MemorySet(sequence, 0, sizeof(*sequence));

    sequence->alg     = exported->alg;
    sequence->keyName = exported->keyName;

    switch(exported->alg)
    {
        case TPM_ALG_HMAC:
            CryptoHash_ImportHmacState(&sequence->state.hmac, &exported->state.hmac);
            break;
#if ALG_RSA
        case TPM_ALG_RSA:
            CryptoHash_ImportState(&sequence->state.rsa, &exported->state.rsa);
            break;
#endif  // ALG_RSA
#if ALG_ECC
        case TPM_ALG_ECC:
            CryptoHash_ImportState(&sequence->state.ecc, &exported->state.ecc);
            break;
#endif  // ALG_ECC
#if ALG_MLDSA
        case TPM_ALG_MLDSA:
            sequence->state.mldsa = CryptoMldsa_VerifySequenceInit();
            result = CryptoMldsa_VerifySequenceImport(&exported->state.mldsa,
                                                      &sequence->state.mldsa);
            if(result != TPM_RC_SUCCESS)
            {
                // 185TODO: get rid of the need for this
                CryptoMldsa_VerifySequenceFree(&sequence->state.mldsa);
                return result;
            }
            break;
#endif  // ALG_MLDSA
        default:
            return TPM_RC_SCHEME;
    }

    CryptoHash_ImportHmacState(&sequence->ticketState, &exported->ticketState);

    return result;
}

// See declaration in CryptSigSequence.h
TPM_RC CryptoCommon_VerifySequenceUpdate2B(
    VERIFICATION_SEQUENCE* sequence,  // IN/OUT: the running sequence state
    TPM2B*                 bIn        // IN: 2B containing the data
)
{
    pAssert_RC(sequence != NULL && bIn != NULL);

    if(sequence->ticketState.hashState.hashAlg != TPM_ALG_NULL)
    {
        CryptoCommon_DigestUpdate2B(&sequence->ticketState.hashState, bIn);
    }

    switch(sequence->alg)
    {
        case TPM_ALG_HMAC:
            CryptoCommon_DigestUpdate2B(&sequence->state.hmac.hashState, bIn);
            return TPM_RC_SUCCESS;
#if ALG_RSA
        case TPM_ALG_RSA:
            CryptoCommon_DigestUpdate2B(&sequence->state.rsa, bIn);
            return TPM_RC_SUCCESS;
#endif  // ALG_RSA
#if ALG_ECC
        case TPM_ALG_ECC:
            CryptoCommon_DigestUpdate2B(&sequence->state.ecc, bIn);
            return TPM_RC_SUCCESS;
#endif  // ALG_ECC
#if ALG_MLDSA
        case TPM_ALG_MLDSA:
            return CryptoMldsa_VerifySequenceUpdate(&sequence->state.mldsa, bIn);
#endif  // ALG_MLDSA
        default:
            return TPM_RC_SCHEME;
    }
}

// See declaration in CryptSigSequence.h
TPM_RC CryptoCommon_VerifySequenceFinish(
    VERIFICATION_SEQUENCE* sequence,  // IN/OUT: the running sequence state
    OBJECT*                key,       // IN: key being used for verification
    TPMT_SIGNATURE*        sig,       // IN: Signature to test
    TPMT_TK_VERIFIED*      ticket     // OUT: Ticket (TPM_ST_MESSAGE_VERIFIED)
)
{
    TPM2B_DIGEST digest;
    TPM_RC       result = TPM_RC_SCHEME;

    pAssert_RC(sequence != NULL && key != NULL && sig != NULL && ticket != NULL);

    if(!MemoryEqual2B(&sequence->keyName.b, &key->name.b))
    {
#if ALG_MLDSA
        if(sequence->alg == TPM_ALG_MLDSA)
        {
            // 185TODO: get rid of the need for this
            CryptoMldsa_VerifySequenceFree(&sequence->state.mldsa);
        }
#endif  // ALG_MLDSA
        return TPM_RC_SIGN_CONTEXT_KEY;
    }

    switch(sequence->alg)
    {
        case TPM_ALG_HMAC:
        {
            // We checked that this key's scheme is HMAC when we created the sequence.
            TPMI_ALG_HASH hashAlg = key->publicArea.parameters.keyedHashDetail.scheme
                                        .details.hmac.hashAlg;
            TPMT_HA hmac;
            // Consistency-check the output signature structure against the key.
            if(sig->sigAlg != TPM_ALG_HMAC || sig->signature.hmac.hashAlg != hashAlg)
            {
                return TPM_RC_SCHEME;
            }
            hmac.hashAlg = hashAlg;
            CryptoHash_HmacEnd(&sequence->state.hmac,
                               CryptoCommon_HashGetDigestSize(hashAlg),
                               (BYTE*)&hmac.digest);
            if(!MemoryEqual(&hmac.digest,
                            &sig->signature.hmac.digest,
                            CryptoCommon_HashGetDigestSize(hashAlg)))
            {
                result = TPM_RC_SIGNATURE;
            }
            else
            {
                result = TPM_RC_SUCCESS;
            }
            break;
        }
#if ALG_RSA
        case TPM_ALG_RSA:
        {
            TPMT_SIG_SCHEME scheme = {
                .scheme = TPM_ALG_NULL,
            };
            // Consistency-check the output signature structure against the key.
            if(!CryptoCommon_SelectSignScheme(key, &scheme)
               || sig->sigAlg != scheme.scheme
               || CryptoCommon_GetSignHashAlg(sig)
                      != CryptoCommon_GetSignSchemeHashAlg(&scheme))
            {
                return TPM_RC_SCHEME;
            }
            digest.t.size = CryptoHash_HashEnd(
                &sequence->state.rsa, sizeof(digest.t.buffer), digest.t.buffer);
            result = CryptoRsa_ValidateSignature(sig, key, &digest);
            break;
        }
#endif  // ALG_RSA
#if ALG_ECC
        case TPM_ALG_ECC:
        {
            TPMT_SIG_SCHEME scheme = {
                .scheme = TPM_ALG_NULL,
            };
            // Consistency-check the output signature structure against the key.
            if(!CryptoCommon_SelectSignScheme(key, &scheme)
               || sig->sigAlg != scheme.scheme
               || CryptoCommon_GetSignHashAlg(sig)
                      != CryptoCommon_GetSignSchemeHashAlg(&scheme))
            {
                return TPM_RC_SCHEME;
            }
            digest.t.size = CryptoHash_HashEnd(
                &sequence->state.ecc, sizeof(digest.t.buffer), digest.t.buffer);
            result = CryptoEcc_ValidateSignature(sig, key, &digest);
            break;
        }
#endif  // ALG_ECC
#if ALG_MLDSA
        case TPM_ALG_MLDSA:
            if(sig->sigAlg != TPM_ALG_MLDSA)
            {
                // 185TODO: get rid of the need for this
                CryptoMldsa_VerifySequenceFree(&sequence->state.mldsa);
                return TPM_RC_SCHEME;
            }
            result = CryptoMldsa_VerifySequenceComplete(
                key->publicArea.parameters.mldsaDetail.parameterSet,
                &key->publicArea.unique.mldsa,
                &sequence->state.mldsa,
                &sig->signature.mldsa);
            // 185TODO: get rid of the need for this
            CryptoMldsa_VerifySequenceFree(&sequence->state.mldsa);
            break;
#endif  // ALG_MLDSA
        default:
            return TPM_RC_SCHEME;
    }

    if(result != TPM_RC_SUCCESS)
    {
        return result;
    }

    if(key->hierarchy == TPM_RH_NULL || key->publicArea.nameAlg == TPM_ALG_NULL)
    {
        // If the hierarchy is NULL, or the key's nameAlg is NULL, create a NULL ticket.
        ticket->tag           = TPM_ST_MESSAGE_VERIFIED;
        ticket->hierarchy     = TPM_RH_NULL;
        ticket->digest.t.size = 0;
    }
    else
    {
        // Finish computing the ticket.
        result = CryptoCommon_TicketMessageVerifiedFinish(
            key->hierarchy, &sequence->ticketState, &key->name, ticket);
        if(result != TPM_RC_SUCCESS)
        {
            return result;
        }
    }

    return TPM_RC_SUCCESS;
}

// See declaration in CryptSigSequence.h
void CryptoCommon_VerifySequenceFree(
    VERIFICATION_SEQUENCE* sequence  // IN/OUT: the running sequence state
)
{
    pAssert_VOID_OK(sequence != NULL);

#if ALG_MLDSA
    if(sequence->alg == TPM_ALG_MLDSA)
    {
        CryptoMldsa_VerifySequenceFree(&sequence->state.mldsa);
    }
#endif  // ALG_MLDSA
    MemorySet(sequence, 0, sizeof(*sequence));
}
