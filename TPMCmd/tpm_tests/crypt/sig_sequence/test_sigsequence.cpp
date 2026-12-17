// Include most C++ headers, then include TPM reference code C headers.
// https://stackoverflow.com/questions/69644782/extern-c-before-or-after-library-header-includes

#include <vector>
#include <string>
#include <gtest/gtest.h>
#include <gtest/gtest-spi.h>

// Undefine the FAIL macro from googletest because it conflicts with TPM. We will restore it below.
#undef FAIL
extern "C"
{
#include "TpmConfiguration/TpmProfile.h"
#include "Tpm.h"
#include "CryptSigSequence.h"
}
// C++ header that includes C headers
#include "tpm_tests_util.h"

// restore googletest's FAIL macro
#undef FAIL
#define FAIL() GTEST_FAIL()

struct TestKey
{
    std::string    name;
    TPMT_PUBLIC    publicArea;
    TPMT_SENSITIVE sensitive;
};

class SigSequenceTest : public ::testing::TestWithParam<TestKey>
{
};

void SignInChunks(std::span<const BYTE> msg,
                  size_t                chunkSize,
                  OBJECT*               signingKey,
                  bool                  allowAttestationMessages,
                  TPMT_SIGNATURE*       sigOut,
                  std::span<const BYTE> ctx = {})
{
    // Sign in one big chunk if no chunk size is specified.
    if(chunkSize == 0)
    {
        chunkSize = msg.size();
    }

    TPM2B_SIGNATURE_CTX ctx2B;
    ctx2B.b.size = 0;
    // If context was provided, use it.
    if(ctx.size() > 0)
    {
        ctx2B = TPM2BFromBytes<TPM2B_SIGNATURE_CTX>(ctx);
    }

    SIGNATURE_SEQUENCE seq;

    TPM_RC             result;
    if(allowAttestationMessages)
    {
        result = CryptoCommon_SignSequenceBeginInternalAttestationMessage(
            &seq, signingKey, &ctx2B.b);
    }
    else
    {
        result = CryptoCommon_SignSequenceBegin(&seq, signingKey, &ctx2B.b);
    }
    EXPECT_TPM_RC_SUCCESS(result);
    if(result != TPM_RC_SUCCESS)
    {
        CryptoCommon_SignSequenceFree(&seq);
        return;
    }

    for(size_t offset = 0; offset < msg.size(); offset += chunkSize)
    {
        auto chunk2B = TPM2BFromBytes<TPM2B_MAX_BUFFER>(
            msg.subspan(offset, std::min(chunkSize, msg.size() - offset)));
        result = CryptoCommon_SignSequenceUpdate2B(&seq, &chunk2B.b);
        EXPECT_TPM_RC_SUCCESS(result);
        if(result != TPM_RC_SUCCESS)
        {
            CryptoCommon_SignSequenceFree(&seq);
            return;
        }
    }

    EXPECT_TPM_RC_SUCCESS(CryptoCommon_SignSequenceFinish(&seq, signingKey, sigOut));
    CryptoCommon_SignSequenceFree(&seq);
}

void VerifyInChunks(std::span<const BYTE> msg,
                    size_t                chunkSize,
                    OBJECT*               verifyingKey,
                    TPMT_SIGNATURE*       sig,
                    TPMT_TK_VERIFIED*     ticketOut,
                    std::span<const BYTE> ctx = {})
{
    // 185TODO: Make a copy of the signature in case the implementation overwrites it in place.
    TPMT_SIGNATURE sigCopy = *sig;

    // Verify in one big chunk if no chunk size is specified.
    if(chunkSize == 0)
    {
        chunkSize = msg.size();
    }

    TPM2B_SIGNATURE_CTX ctx2B;
    ctx2B.b.size = 0;
    // If context was provided, use it.
    if(ctx.size() > 0)
    {
        ctx2B = TPM2BFromBytes<TPM2B_SIGNATURE_CTX>(ctx);
    }

    VERIFICATION_SEQUENCE seq;

    TPM_RC result = CryptoCommon_VerifySequenceBegin(&seq, verifyingKey, &ctx2B.b);
    EXPECT_TPM_RC_SUCCESS(result);
    if(result != TPM_RC_SUCCESS)
    {
        CryptoCommon_VerifySequenceFree(&seq);
        return;
    }

    for(size_t offset = 0; offset < msg.size(); offset += chunkSize)
    {
        auto chunk2B = TPM2BFromBytes<TPM2B_MAX_BUFFER>(
            msg.subspan(offset, std::min(chunkSize, msg.size() - offset)));
        result = CryptoCommon_VerifySequenceUpdate2B(&seq, &chunk2B.b);
        if(result != TPM_RC_SUCCESS)
        {
            CryptoCommon_VerifySequenceFree(&seq);
            return;
        }
    }

    EXPECT_TPM_RC_SUCCESS(
        CryptoCommon_VerifySequenceFinish(&seq, verifyingKey, &sigCopy, ticketOut));
    CryptoCommon_VerifySequenceFree(&seq);
}

TEST_P(SigSequenceTest, SignVerify)
{
    TestKey testKey = GetParam();

    CryptoRand_LibStartup();

    // Our interface takes a whole OBJECT but only uses the key material.
    // Mock out the unused parts.
    OBJECT key = OBJECT{
        .attributes    = {},
        .publicArea    = testKey.publicArea,
        .sensitive     = testKey.sensitive,
        .qualifiedName = {},
        .evictHandle   = TPM_RH_NULL,
        .name          = {},
        .hierarchy     = TPM_RH_OWNER,
    };

    std::string msg = "Lorem ipsum dolor sit amet, consectetur adipiscing elit, sed "
                      "do eiusmod tempor incididunt ut labore et dolore magna "
                      "aliqua. Ut enim ad minim veniam, quis nostrud exercitation "
                      "ullamco laboris nisi ut aliquip ex ea commodo consequat. Duis "
                      "aute irure dolor in reprehenderit in voluptate velit esse "
                      "cillum dolore eu fugiat nulla pariatur. Excepteur sint "
                      "occaecat cupidatat non proident, sunt in culpa qui officia "
                      "deserunt mollit anim id est laborum.";
    std::vector<BYTE> msgBytes(msg.begin(), msg.end());

    // Sign the same message as one big chunk, and in chunks of various big-enough-for-safety-checks sizes.
    std::vector<TPMT_SIGNATURE> sigs;
    TPMT_SIGNATURE              sig;
    SignInChunks(msgBytes, 0, &key, false, &sig);
    sigs.push_back(sig);
    SignInChunks(msgBytes, 4, &key, false, &sig);
    sigs.push_back(sig);
    SignInChunks(msgBytes, 5, &key, false, &sig);
    sigs.push_back(sig);
    SignInChunks(msgBytes, 17, &key, false, &sig);
    sigs.push_back(sig);

    // For a non-restricted key, sign the message in chunks of 1 byte at a time.
    if(!IS_ATTRIBUTE(key.publicArea.objectAttributes, TPMA_OBJECT, restricted))
    {
        SignInChunks(msgBytes, 1, &key, false, &sig);
        sigs.push_back(sig);
    }
    else
    {
        // For a restricted key, we expect this to fail.
        // https://medias.cdn.trustedcomputinggroup.org/production/Trusted_Platform_Module_2_0_Library_Part_3_Commands_Version_185_pub_87a5c10230.pdf#page=145
        EXPECT_NONFATAL_FAILURE(SignInChunks(msgBytes, 1, &key, false, &sig), "");
    }

    // Verify each signature in one big chunk, chunks of 4 bytes at a time, and one byte at a time.
    for(TPMT_SIGNATURE sig : sigs)
    {
        TPMT_TK_VERIFIED ticket0;
        VerifyInChunks(msgBytes, 0, &key, &sig, &ticket0);
        EXPECT_EQ(ticket0.tag, TPM_ST_MESSAGE_VERIFIED);
        EXPECT_NE(ticket0.hierarchy, TPM_RH_NULL);
        EXPECT_GT(ticket0.digest.t.size, 0);

        TPMT_TK_VERIFIED ticket4;
        VerifyInChunks(msgBytes, 4, &key, &sig, &ticket4);
        EXPECT_EQ(ticket4.tag, TPM_ST_MESSAGE_VERIFIED);
        EXPECT_NE(ticket4.hierarchy, TPM_RH_NULL);
        EXPECT_EQ(BytesFromTPM2B(ticket4.digest.b), BytesFromTPM2B(ticket0.digest.b));

        TPMT_TK_VERIFIED ticket1;
        VerifyInChunks(msgBytes, 1, &key, &sig, &ticket1);

        EXPECT_EQ(ticket1.tag, TPM_ST_MESSAGE_VERIFIED);
        EXPECT_NE(ticket1.hierarchy, TPM_RH_NULL);
        EXPECT_EQ(BytesFromTPM2B(ticket1.digest.b), BytesFromTPM2B(ticket0.digest.b));
    }
}

TEST_P(SigSequenceTest, SignVerifyWithContext)
{
    TestKey testKey = GetParam();

    CryptoRand_LibStartup();

    // Our interface takes a whole OBJECT but only uses the key material.
    // Mock out the unused parts.
    OBJECT key = OBJECT{
        .attributes    = {},
        .publicArea    = testKey.publicArea,
        .sensitive     = testKey.sensitive,
        .qualifiedName = {},
        .evictHandle   = TPM_RH_NULL,
        .name          = {},
        .hierarchy     = TPM_RH_OWNER,
    };

    std::string msg = "Lorem ipsum dolor sit amet, consectetur adipiscing elit, sed "
                      "do eiusmod tempor incididunt ut labore et dolore magna "
                      "aliqua. Ut enim ad minim veniam, quis nostrud exercitation "
                      "ullamco laboris nisi ut aliquip ex ea commodo consequat. Duis "
                      "aute irure dolor in reprehenderit in voluptate velit esse "
                      "cillum dolore eu fugiat nulla pariatur. Excepteur sint "
                      "occaecat cupidatat non proident, sunt in culpa qui officia "
                      "deserunt mollit anim id est laborum.";
    std::vector<BYTE> msgBytes(msg.begin(), msg.end());

    std::string       ctx = "Be yourself; everyone else is already taken.";
    std::vector<BYTE> ctxBytes(ctx.begin(), ctx.end());

    // Sign the same message as one big chunk, and in chunks of various big-enough-for-safety-checks sizes.
    std::vector<TPMT_SIGNATURE> sigs;
    TPMT_SIGNATURE              sig;

    if(key.publicArea.type != TPM_ALG_MLDSA)
    {
        // Context is not supported.
        EXPECT_NONFATAL_FAILURE(
            SignInChunks(msgBytes, 0, &key, false, &sig, ctxBytes), "");
        GTEST_SKIP() << "Context is not supported for this key";
    }

    SignInChunks(msgBytes, 0, &key, false, &sig, ctxBytes);
    sigs.push_back(sig);
    SignInChunks(msgBytes, 4, &key, false, &sig, ctxBytes);
    sigs.push_back(sig);
    SignInChunks(msgBytes, 5, &key, false, &sig, ctxBytes);
    sigs.push_back(sig);
    SignInChunks(msgBytes, 17, &key, false, &sig, ctxBytes);
    sigs.push_back(sig);

    // Verify each signature in one big chunk, chunks of 4 bytes at a time, and one byte at a time.
    for(TPMT_SIGNATURE sig : sigs)
    {
        TPMT_TK_VERIFIED ticket0;
        VerifyInChunks(msgBytes, 0, &key, &sig, &ticket0, ctxBytes);
        EXPECT_EQ(ticket0.tag, TPM_ST_MESSAGE_VERIFIED);
        EXPECT_NE(ticket0.hierarchy, TPM_RH_NULL);
        EXPECT_GT(ticket0.digest.t.size, 0);

        TPMT_TK_VERIFIED ticket4;
        VerifyInChunks(msgBytes, 4, &key, &sig, &ticket4, ctxBytes);
        EXPECT_EQ(ticket4.tag, TPM_ST_MESSAGE_VERIFIED);
        EXPECT_NE(ticket4.hierarchy, TPM_RH_NULL);
        EXPECT_EQ(BytesFromTPM2B(ticket4.digest.b), BytesFromTPM2B(ticket0.digest.b));

        TPMT_TK_VERIFIED ticket1;
        VerifyInChunks(msgBytes, 1, &key, &sig, &ticket1, ctxBytes);

        EXPECT_EQ(ticket1.tag, TPM_ST_MESSAGE_VERIFIED);
        EXPECT_NE(ticket1.hierarchy, TPM_RH_NULL);
        EXPECT_EQ(BytesFromTPM2B(ticket1.digest.b), BytesFromTPM2B(ticket0.digest.b));
    }
}

TEST_P(SigSequenceTest, SignFalseAttestationMsg)
{
    TestKey testKey = GetParam();

    CryptoRand_LibStartup();

    // Our interface takes a whole OBJECT but only uses the key material.
    // Mock out the unused parts.
    OBJECT key = OBJECT{
        .attributes    = {},
        .publicArea    = testKey.publicArea,
        .sensitive     = testKey.sensitive,
        .qualifiedName = {},
        .evictHandle   = TPM_RH_NULL,
        .name          = {},
        .hierarchy     = TPM_RH_OWNER,
    };

    std::string msg = "\xffTCGLorem ipsum dolor sit amet, consectetur adipiscing "
                      "elit, sed do eiusmod tempor incididunt ut labore et dolore "
                      "magna aliqua. Ut enim ad minim veniam, quis nostrud "
                      "exercitation ullamco laboris nisi ut aliquip ex ea commodo "
                      "consequat. Duis aute irure dolor in reprehenderit in "
                      "voluptate velit esse cillum dolore eu fugiat nulla pariatur. "
                      "Excepteur sint occaecat cupidatat non proident, sunt in culpa "
                      "qui officia deserunt mollit anim id est laborum.";
    std::vector<BYTE> msgBytes(msg.begin(), msg.end());

    // Sign the same message as one big chunk, and in chunks of various big-enough-for-safety-checks sizes.
    TPMT_SIGNATURE sig;
    if(IS_ATTRIBUTE(key.publicArea.objectAttributes, TPMA_OBJECT, restricted))
    {
        EXPECT_NONFATAL_FAILURE(SignInChunks(msgBytes, 0, &key, false, &sig), "");
        EXPECT_NONFATAL_FAILURE(SignInChunks(msgBytes, 1, &key, false, &sig), "");
        EXPECT_NONFATAL_FAILURE(SignInChunks(msgBytes, 4, &key, false, &sig), "");
        EXPECT_NONFATAL_FAILURE(SignInChunks(msgBytes, 5, &key, false, &sig), "");
        EXPECT_NONFATAL_FAILURE(SignInChunks(msgBytes, 17, &key, false, &sig), "");
    }
    else
    {
        SignInChunks(msgBytes, 0, &key, false, &sig);
        SignInChunks(msgBytes, 1, &key, false, &sig);
        SignInChunks(msgBytes, 4, &key, false, &sig);
        SignInChunks(msgBytes, 5, &key, false, &sig);
        SignInChunks(msgBytes, 17, &key, false, &sig);
    }
}

TEST_P(SigSequenceTest, SignTrueAttestationMsg)
{
    TestKey testKey = GetParam();

    CryptoRand_LibStartup();

    // Our interface takes a whole OBJECT but only uses the key material.
    // Mock out the unused parts.
    OBJECT key = OBJECT{
        .attributes    = {},
        .publicArea    = testKey.publicArea,
        .sensitive     = testKey.sensitive,
        .qualifiedName = {},
        .evictHandle   = TPM_RH_NULL,
        .name          = {},
        .hierarchy     = TPM_RH_OWNER,
    };

    std::string msg = "\xffTCGLorem ipsum dolor sit amet, consectetur adipiscing "
                      "elit, sed do eiusmod tempor incididunt ut labore et dolore "
                      "magna aliqua. Ut enim ad minim veniam, quis nostrud "
                      "exercitation ullamco laboris nisi ut aliquip ex ea commodo "
                      "consequat. Duis aute irure dolor in reprehenderit in "
                      "voluptate velit esse cillum dolore eu fugiat nulla pariatur. "
                      "Excepteur sint occaecat cupidatat non proident, sunt in culpa "
                      "qui officia deserunt mollit anim id est laborum.";
    std::vector<BYTE> msgBytes(msg.begin(), msg.end());

    // Sign the same message as one big chunk, and in chunks of various big-enough-for-safety-checks sizes.
    std::vector<TPMT_SIGNATURE> sigs;
    TPMT_SIGNATURE              sig;

    SignInChunks(msgBytes, 0, &key, true, &sig);
    sigs.push_back(sig);
    SignInChunks(msgBytes, 1, &key, true, &sig);
    sigs.push_back(sig);
    SignInChunks(msgBytes, 4, &key, true, &sig);
    sigs.push_back(sig);
    SignInChunks(msgBytes, 5, &key, true, &sig);
    sigs.push_back(sig);
    SignInChunks(msgBytes, 17, &key, true, &sig);
    sigs.push_back(sig);

    // Verify each signature in one big chunk, chunks of 4 bytes at a time, and one byte at a time.
    for(TPMT_SIGNATURE sig : sigs)
    {
        TPMT_TK_VERIFIED ticket0;
        VerifyInChunks(msgBytes, 0, &key, &sig, &ticket0);
        EXPECT_EQ(ticket0.tag, TPM_ST_MESSAGE_VERIFIED);
        EXPECT_NE(ticket0.hierarchy, TPM_RH_NULL);
        EXPECT_GT(ticket0.digest.t.size, 0);

        TPMT_TK_VERIFIED ticket4;
        VerifyInChunks(msgBytes, 4, &key, &sig, &ticket4);
        EXPECT_EQ(ticket4.tag, TPM_ST_MESSAGE_VERIFIED);
        EXPECT_NE(ticket4.hierarchy, TPM_RH_NULL);
        EXPECT_EQ(BytesFromTPM2B(ticket4.digest.b), BytesFromTPM2B(ticket0.digest.b));

        TPMT_TK_VERIFIED ticket1;
        VerifyInChunks(msgBytes, 1, &key, &sig, &ticket1);

        EXPECT_EQ(ticket1.tag, TPM_ST_MESSAGE_VERIFIED);
        EXPECT_NE(ticket1.hierarchy, TPM_RH_NULL);
        EXPECT_EQ(BytesFromTPM2B(ticket1.digest.b), BytesFromTPM2B(ticket0.digest.b));
    }
}

void SignWithExportImport(std::span<const BYTE> msg,
                          size_t                splitPoint,
                          OBJECT*               signingKey,
                          TPMT_SIGNATURE*       sigOut)
{
    TPM2B_SIGNATURE_CTX ctx2B;
    ctx2B.b.size = 0;

    SIGNATURE_SEQUENCE seq;
    EXPECT_TPM_RC_SUCCESS(CryptoCommon_SignSequenceBegin(&seq, signingKey, &ctx2B.b));

    if(splitPoint > 0)
    {
        auto firstPart = TPM2BFromBytes<TPM2B_MAX_BUFFER>(msg.subspan(0, splitPoint));
        EXPECT_TPM_RC_SUCCESS(CryptoCommon_SignSequenceUpdate2B(&seq, &firstPart.b));
    }

    EXPORTED_SIGNATURE_SEQUENCE exported;
    EXPECT_TPM_RC_SUCCESS(CryptoCommon_SignSequenceExport(&seq, &exported));
    CryptoCommon_SignSequenceFree(&seq);

    SIGNATURE_SEQUENCE imported;
    EXPECT_TPM_RC_SUCCESS(CryptoCommon_SignSequenceImport(&exported, &imported));

    if(splitPoint < msg.size())
    {
        auto secondPart = TPM2BFromBytes<TPM2B_MAX_BUFFER>(msg.subspan(splitPoint));
        EXPECT_TPM_RC_SUCCESS(
            CryptoCommon_SignSequenceUpdate2B(&imported, &secondPart.b));
    }

    EXPECT_TPM_RC_SUCCESS(
        CryptoCommon_SignSequenceFinish(&imported, signingKey, sigOut));
    CryptoCommon_SignSequenceFree(&imported);
}

void VerifyWithExportImport(std::span<const BYTE> msg,
                            size_t                splitPoint,
                            OBJECT*               verifyingKey,
                            TPMT_SIGNATURE*       sig,
                            TPMT_TK_VERIFIED*     ticketOut)
{
    TPMT_SIGNATURE      sigCopy = *sig;

    TPM2B_SIGNATURE_CTX ctx2B;
    ctx2B.b.size = 0;

    VERIFICATION_SEQUENCE seq;
    EXPECT_TPM_RC_SUCCESS(
        CryptoCommon_VerifySequenceBegin(&seq, verifyingKey, &ctx2B.b));

    if(splitPoint > 0)
    {
        auto firstPart = TPM2BFromBytes<TPM2B_MAX_BUFFER>(msg.subspan(0, splitPoint));
        EXPECT_TPM_RC_SUCCESS(
            CryptoCommon_VerifySequenceUpdate2B(&seq, &firstPart.b));
    }

    EXPORTED_VERIFICATION_SEQUENCE exported;
    EXPECT_TPM_RC_SUCCESS(CryptoCommon_VerifySequenceExport(&seq, &exported));
    CryptoCommon_VerifySequenceFree(&seq);

    VERIFICATION_SEQUENCE imported;
    EXPECT_TPM_RC_SUCCESS(CryptoCommon_VerifySequenceImport(&exported, &imported));

    if(splitPoint < msg.size())
    {
        auto secondPart = TPM2BFromBytes<TPM2B_MAX_BUFFER>(msg.subspan(splitPoint));
        EXPECT_TPM_RC_SUCCESS(
            CryptoCommon_VerifySequenceUpdate2B(&imported, &secondPart.b));
    }

    EXPECT_TPM_RC_SUCCESS(CryptoCommon_VerifySequenceFinish(
        &imported, verifyingKey, &sigCopy, ticketOut));
    CryptoCommon_VerifySequenceFree(&imported);
}

TEST_P(SigSequenceTest, SignVerifyExportImport)
{
    TestKey testKey = GetParam();

    CryptoRand_LibStartup();

    OBJECT key = OBJECT{
        .attributes    = {},
        .publicArea    = testKey.publicArea,
        .sensitive     = testKey.sensitive,
        .qualifiedName = {},
        .evictHandle   = TPM_RH_NULL,
        .name          = {},
        .hierarchy     = TPM_RH_OWNER,
    };

    std::string msg = "Lorem ipsum dolor sit amet, consectetur adipiscing elit, sed "
                      "do eiusmod tempor incididunt ut labore et dolore magna "
                      "aliqua. Ut enim ad minim veniam, quis nostrud exercitation "
                      "ullamco laboris nisi ut aliquip ex ea commodo consequat. Duis "
                      "aute irure dolor in reprehenderit in voluptate velit esse "
                      "cillum dolore eu fugiat nulla pariatur. Excepteur sint "
                      "occaecat cupidatat non proident, sunt in culpa qui officia "
                      "deserunt mollit anim id est laborum.";
    std::vector<BYTE>   msgBytes(msg.begin(), msg.end());

    std::vector<size_t> splitPoints = {0, 4, msgBytes.size() / 2, msgBytes.size()};

    // Produce signatures with export/import at various split points.
    std::vector<TPMT_SIGNATURE> sigs;
    for(size_t split : splitPoints)
    {
        TPMT_SIGNATURE sig;
        SignWithExportImport(msgBytes, split, &key, &sig);
        sigs.push_back(sig);
    }

    // For a non-restricted key, splitting after 1 byte also succeeds.
    TPMT_SIGNATURE sig;
    if(!IS_ATTRIBUTE(key.publicArea.objectAttributes, TPMA_OBJECT, restricted))
    {
        SignWithExportImport(msgBytes, 1, &key, &sig);
        sigs.push_back(sig);
    }
    else
    {
        EXPECT_NONFATAL_FAILURE(SignWithExportImport(msgBytes, 1, &key, &sig), "");
    }

    // Verify all signatures with export/import at various split points.
    for(TPMT_SIGNATURE& sig : sigs)
    {
        TPMT_TK_VERIFIED expectedTicket;
        VerifyInChunks(msgBytes, 0, &key, &sig, &expectedTicket);

        for(size_t split : splitPoints)
        {
            TPMT_TK_VERIFIED ticket;
            VerifyWithExportImport(msgBytes, split, &key, &sig, &ticket);
            EXPECT_EQ(ticket.tag, TPM_ST_MESSAGE_VERIFIED);
            EXPECT_EQ(ticket.hierarchy, expectedTicket.hierarchy);
            EXPECT_EQ(BytesFromTPM2B(ticket.digest.b),
                      BytesFromTPM2B(expectedTicket.digest.b));
        }
    }
}

TestKey MakeMldsaTestKey(std::string      name,
                         TPMI_MLDSA_PARMS parameterSet,
                         std::string_view seedHex,
                         BOOL             restricted)
{
    TPM2B_PRIVATE_KEY_MLDSA seed2b =
        TPM2BFromBytes<TPM2B_PRIVATE_KEY_MLDSA>(BytesFromHexString(seedHex));
    TPM2B_PUBLIC_KEY_MLDSA pub2b;
    ASSERT_TPM_RC_SUCCESS(
        CryptoMldsa_Internal_GenerateKeyFromSeed(parameterSet, &seed2b, &pub2b));

    TestKey key{
        .name       = std::move(name),
        .publicArea = {},
        .sensitive  = {},
    };
    key.publicArea.type    = TPM_ALG_MLDSA;
    key.publicArea.nameAlg = TPM_ALG_SHA256;
    SET_ATTRIBUTE(key.publicArea.objectAttributes, TPMA_OBJECT, sign);
    if(restricted)
    {
        SET_ATTRIBUTE(key.publicArea.objectAttributes, TPMA_OBJECT, restricted);
    }
    key.publicArea.parameters.mldsaDetail.parameterSet = parameterSet;
    key.publicArea.unique.mldsa                        = pub2b;
    key.sensitive.sensitiveType                        = TPM_ALG_MLDSA;
    key.sensitive.sensitive.mldsa                      = seed2b;
    return key;
}

TestKey MakeHmacTestKey(
    std::string name, TPMI_ALG_HASH hashAlg, std::string_view keyHex, BOOL restricted)
{
    TPM2B_SENSITIVE_DATA key2b =
        TPM2BFromBytes<TPM2B_SENSITIVE_DATA>(BytesFromHexString(keyHex));

    TestKey key{
        .name       = std::move(name),
        .publicArea = {},
        .sensitive  = {},
    };
    key.publicArea.type    = TPM_ALG_KEYEDHASH;
    key.publicArea.nameAlg = TPM_ALG_SHA256;
    SET_ATTRIBUTE(key.publicArea.objectAttributes, TPMA_OBJECT, sign);
    if(restricted)
    {
        SET_ATTRIBUTE(key.publicArea.objectAttributes, TPMA_OBJECT, restricted);
    }
    key.publicArea.parameters.keyedHashDetail.scheme.scheme = TPM_ALG_HMAC;
    key.publicArea.parameters.keyedHashDetail.scheme.details.hmac.hashAlg = hashAlg;
    key.sensitive.sensitiveType  = TPM_ALG_KEYEDHASH;
    key.sensitive.sensitive.bits = key2b;
    return key;
}

std::vector<TestKey> testKeys = {
    MakeHmacTestKey("HMAC_SHA256",
                    TPM_ALG_SHA256,
                    "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f2"
                    "0",
                    FALSE),
    // Note: https://medias.cdn.trustedcomputinggroup.org/production/Trusted_Platform_Module_2_0_Library_Part_3_Commands_Version_185_pub_87a5c10230.pdf#page=174
    // Restricted HMAC keys can't be used with sequences externally.
    MakeHmacTestKey("HMAC_SHA256_restricted",
                    TPM_ALG_SHA256,
                    "201f1e1d1c1b1a191817161514131211100f0e0d0c0b0a09080706050403020"
                    "1",
                    TRUE),
#if RSA_2048
    {
        .name       = "RSAPSS_2048",
        .publicArea = FromBytes<TPMT_PUBLIC>(BytesFromHexString(
            "0001000b000404e00020bef56b8c1cc84e11edd717528d2cd99356bd2bbf8f015209c3f8"
            "4aeeaba8e8a200100016000b0800000000000100c75a9e899d69bb588946e5890dd3318b"
            "6a07a8479899e7f2375ea547e2cb677d0faabdef5b45df35b5122f88b8c7eb7cbb0bbe79"
            "276f8eda16d1cf35ed8075f925442a74bc05aa22a8be262574f78ce1766f16d22023864c"
            "104381aef3fb12ee719f1c7121fe8f4619c01c738286f57d3f0aaeefe02f5d8c67e7571e"
            "7f48dfd7080d296ad5e53363335ea369afd1eb6d1fb87c385dfa754ad011acdecf055b42"
            "fda3455e1758baa21e67ff71d6b564294dbc4589a87bf67f2e0582e57021621291e128c7"
            "bbbecee1ef4ab8d0a680bf238ba0318838f877a1b4a2ca7ddb1b6c1382e7a4dba983e95c"
            "ec769b05b8fdbd70ea87e49da6b45a2713b9c668d61a455d")),
        .sensitive  = FromBytes<TPMT_SENSITIVE>(BytesFromHexString(
            "0001000000000080ec406739d546b34670e64c6fe4cdb750f4848d7a7c1d864f8117b755"
             "b6bf3214a913a28d134f576239fae4fdac8b0975fff377ed936a6ab996521b0460a32634"
             "9c672a89f0f8bd32a5e44ecf70d66d5cd8249c62f1aa5f6d1ad48ee995ce1ee54bde872c"
             "473bb310a982c489d8bd4d15112cbdb317935a4b4e6f8866f27a9af5")),
    },
#endif  // RSA_2048
#if RSA_3072
    {
        .name       = "RSASSA_3072_restricted",
        .publicArea = FromBytes<TPMT_PUBLIC>(BytesFromHexString(
            "0001000b000504e00020bef56b8c1cc84e11edd717528d2cd99356bd2bbf8f015209c3f8"
            "4aeeaba8e8a200100014000b0c00000000000180d1e84bf59d2aff0122de6d52d7fb5efc"
            "38751220dbc135c1cf9d1f263a6ebef6495602a3a0b645462d2f36a369f05dc78c64d5fc"
            "855d808169dcfaaeeb8acf0dbc6664de71badd1387d0b02fa836375b03f492bfbc0c4c6a"
            "b1b8042cdd021a27605cd96ab692732517554a428dc897730259d195d5df606845f0f988"
            "0b0eb284f19f63d8cee2e8e99d9330fc893006bf35141cb76ff549a30d8d5cbbc5bec2ac"
            "275b314694a45886c809ee60ebd2c14f8d091d8bab865886c03cfb5174f948a3efaf89a6"
            "23f3a6406b4e9b911d4c01ee030acb6724e113c85fcadf9c3980c8378a802755c5669139"
            "4de4e9697170b61062575bef35f4ea3ffb9153dfeb705087715a46d84e566d554fd2b786"
            "723e668270ecddd24f477fce6d4355827ce13d139e4340e10100b9b98272911b53a0f1ce"
            "a6f02a22fcfa29dd1431a5f9d95185d8700d1505a70075f60822ea33b2cc3c7185c6974c"
            "014e6d6ddf987591d9a272831844d21214ef77cadc25199084db6ebb4c76b69b16eaca7f"
            "38c15463d827874f")),
        .sensitive  = FromBytes<TPMT_SENSITIVE>(BytesFromHexString(
            "000100200000000000000000000000000000000000000000000000000000000000000000"
             "000000c0e0e2114e2cc1e31dd8bbe393c0f0fcb9f046413d0215a639fee0c687b7fd12f5"
             "8b658f1acadf002b329b83bf3b3915108374ec536aa7d806245bdae5ab91d116c8d6bbcd"
             "ed18a1dbc7d52343751593b154146663ca6ce822379976a14aa20c438d102b9d2496bfac"
             "094f3cd7cb50faf33bb2dee1607086d6c7ca3b17e410cc6a57c9c1d2ce761dfa5957ed50"
             "b910ff800c34a5b47e026af73410da5ac287d7d32507150933f5e756271a4a14ed62f2cc"
             "cda4acd96b8457b942370f8100c906db")),
    },
#endif  // RSA_3072
#if ECC_NIST_P256
    {
        .name       = "ECDSA_P256",
        .publicArea = FromBytes<TPMT_PUBLIC>(BytesFromHexString("0023000b000404e00020"
                                                                "bef56b8c1cc84e11edd7"
                                                                "17528d2cd99356bd2bbf"
                                                                "8f015209c3f84aeeaba8"
                                                                "e8a200100018000b0003"
                                                                "00100020a1ff6bb68595"
                                                                "1d5958c00ec0d0a5fee1"
                                                                "14d592985aa27f73160d"
                                                                "d501a7fc2eca00201836"
                                                                "d3908bbdf592204c4c8f"
                                                                "4d642457a0f75242cc16"
                                                                "d8818c989d129c861bb"
                                                                "8")),
        .sensitive  = FromBytes<TPMT_SENSITIVE>(BytesFromHexString("00230000000000"
                                                                   "20cee9af06e418"
                                                                   "fa95b0705da6bc"
                                                                   "18b25a5fce6cc5"
                                                                   "115b490ad3ad76"
                                                                   "9e3eb52fed")),
    },
#endif  // ECC_NIST_P256
#if ECC_NIST_P384
    {
        .name       = "ECDSA_P384_restricted",
        .publicArea = FromBytes<TPMT_PUBLIC>(
            BytesFromHexString("0023000b000504e00020bef56b8c1cc84e11edd717528d2cd9935"
                               "6bd2bbf8f015209c3f84aeeaba8e8a200100018000c0004001000"
                               "3000689df35c0492759239d50f34bcdc53a6df5e9ad351a3a675d"
                               "b88a163f3fc4c2b07ea8fa27a386dd5eef093082765da00309993"
                               "bcf6f2cc0fa63b0a506e2303d999660a03dbef26a060ff270f83b"
                               "23e02d833f59366c6b3a4a96f5fb8c11fdd3a11")),
        .sensitive = FromBytes<TPMT_SENSITIVE>(BytesFromHexString("002300200000000000"
                                                                  "000000000000000000"
                                                                  "000000000000000000"
                                                                  "000000000000000000"
                                                                  "0000003006d1539fed"
                                                                  "0f67fe456208a0742c"
                                                                  "f3e3d01120a930fc82"
                                                                  "f430b9d066899aca6c"
                                                                  "edb7acbeb7e0fdec56"
                                                                  "ba34a5d6e47743")),
    },
#endif  // ECC_NIST_P384
#if ECC_NIST_P521
    {
        .name       = "ECDSA_P521_restricted",
        .publicArea = FromBytes<TPMT_PUBLIC>(BytesFromHexString(
            "0023000b000504e00020bef56b8c1cc84e11edd717528d2cd99356bd2bbf8f015209c3f8"
            "4aeeaba8e8a200100018000d00050010004200296bd35bae25c66ce604254a82b6776650"
            "ad9183e5d76a1c240a10a2ca1596dc6fef4766c8feb9c9998d4cad4f938e075251968c28"
            "4ab991a44fcb5e0a348081d300420011ce5a582f214be339dc172e9bacd06650a942b6fe"
            "3ea5ba08164ae2fb0651434dfbe03cbac114b4b6ce91ac9284586e768a2512cb803cc391"
            "5764be6eb2d2e6a4")),
        .sensitive = FromBytes<TPMT_SENSITIVE>(BytesFromHexString("002300200000000000"
                                                                  "000000000000000000"
                                                                  "000000000000000000"
                                                                  "000000000000000000"
                                                                  "0000004201e4bc5fac"
                                                                  "422a02ace0558e2c08"
                                                                  "601ac2898bcd1c86fe"
                                                                  "56aaf301e5d7f50ce3"
                                                                  "43a6907f25c667b367"
                                                                  "92813b453d5916efcf"
                                                                  "26236bdb9cc43ded00"
                                                                  "eda624f6e5dfb2")),
    },
#endif  // ECC_NIST_P521
#if MLDSA_44
    MakeMldsaTestKey("MLDSA_44_restricted",
                     TPM_MLDSA_PARMS_44,
                     "D71361C000F9A7BC99DFB425BCB6BB27C32C36AB444FF3708B2D93B4E66D5B5"
                     "B",
                     TRUE),
#endif  // MLDSA_44
#if MLDSA_65
    MakeMldsaTestKey("MLDSA_65",
                     TPM_MLDSA_PARMS_65,
                     "1BD67DC782B2958E189E315C040DD1F64C8AB232A6A170E1A7A52C33F10851B"
                     "1",
                     FALSE),
#endif  // MLDSA_65
#if MLDSA_87
    MakeMldsaTestKey("MLDSA_87_restricted",
                     TPM_MLDSA_PARMS_87,
                     "F7052FBB921759CD8716773BA6355630121D6927899FDDA5768E2BC240FCCB7"
                     "B",
                     TRUE),
#endif  // MLDSA_87
};

// Overriding PrintTo customizes the name of each test case.
void PrintTo(const TestKey& p, ::std::ostream* os)
{
    *os << p.name;
}

INSTANTIATE_TEST_SUITE_P(
    /* no prefix */, SigSequenceTest, ::testing::ValuesIn(testKeys));
