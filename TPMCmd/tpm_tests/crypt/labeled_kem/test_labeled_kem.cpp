// Include most C++ headers, then include TPM reference code C headers.
// https://stackoverflow.com/questions/69644782/extern-c-before-or-after-library-header-includes

#include <vector>
#include <string>
#include <fstream>
#include <nlohmann/json.hpp>
#include <gtest/gtest.h>

// Undefine the FAIL macro from googletest because it conflicts with TPM. We will restore it below.
#undef FAIL
extern "C"
{
#include "TpmConfiguration/TpmProfile.h"
#include "Tpm.h"
#include "CryptoKdf_Interface.h"
#include "CryptoSym_Interface.h"
#include "private/LabeledKem.h"
}
// C++ header that includes C headers
#include "tpm_tests_util.h"

// restore googletest's FAIL macro
#undef FAIL
#define FAIL() GTEST_FAIL()

namespace
{
using nlohmann::json;

TPM2B_MAX_BUFFER MakeNullTerminatedLabel(std::string_view label)
{
    std::vector<unsigned char> bytes(label.begin(), label.end());
    bytes.push_back(0x00);
    return TPM2BFromBytes<TPM2B_MAX_BUFFER>(bytes);
}

void ExpectNullNameAlgRejected(const std::string& publicHex,
                               const std::string& privateHex,
                               std::string_view   label,
                               const std::string& ciphertextHex,
                               TPM_RC             expectedRc,
                               OBJECT*            outKey = nullptr)
{
    auto pub    = FromBytes<TPMT_PUBLIC>(BytesFromHexString(publicHex));
    auto priv   = FromBytes<TPMT_SENSITIVE>(BytesFromHexString(privateHex));
    pub.nameAlg = TPM_ALG_NULL;

    OBJECT key  = OBJECT{
         .attributes    = {},
         .publicArea    = pub,
         .sensitive     = priv,
         .qualifiedName = {},
         .evictHandle   = TPM_RH_NULL,
         .name          = {},
         .hierarchy     = TPM_RH_NULL,
    };

    CryptoRand_LibStartup();
    auto                   label2b = MakeNullTerminatedLabel(label);
    TPM2B_DATA             secret2b;
    TPM2B_ENCRYPTED_SECRET ciphertext2b =
        TPM2BFromBytes<TPM2B_ENCRYPTED_SECRET>(BytesFromHexString(ciphertextHex));
    EXPECT_EQ(CryptoCommon_SecretEncrypt(&key, &label2b.b, &secret2b, &ciphertext2b),
              expectedRc);
    EXPECT_EQ(
        CryptoCommon_SecretDecrypt(&key, NULL, &label2b.b, &ciphertext2b, &secret2b),
        expectedRc);
    if(outKey != nullptr)
    {
        *outKey = key;
    }
}
}  // namespace

#if ALG_RSA

struct TestCaseRsa
{
    // Unique name for the test case.
    std::string name;
    // The full serialized TPMT_PUBLIC (hex-encoded)
    std::string publicHex;
    // The full serialized TPMT_SENSITIVE (hex-encoded)
    std::string privateHex;
    // The label (used as-is, NOT hex-encoded)
    std::string label;
    // The shared secret (hex-encoded)
    std::string sharedSecretHex;
    // The ciphertext (hex-encoded)
    std::string ciphertextHex;
};

// Overriding PrintTo customizes the name of each test case.
void PrintTo(const TestCaseRsa& p, ::std::ostream* os)
{
    *os << p.name;
}

// LabeledKemTestRsa is a parameterized test, parameterized on the type
// TestCaseRsa, to allow each case in the JSON file to be reported as its own
// subtest.
class LabeledKemTestRsa : public ::testing::TestWithParam<TestCaseRsa>
{
};

TEST_P(LabeledKemTestRsa, KAT)
{
    TestCaseRsa testCase = GetParam();

    auto        pub = FromBytes<TPMT_PUBLIC>(BytesFromHexString(testCase.publicHex));
    auto priv = FromBytes<TPMT_SENSITIVE>(BytesFromHexString(testCase.privateHex));
    std::vector<unsigned char> label(testCase.label.begin(), testCase.label.end());
    label.push_back(0x00);
    auto label2b        = TPM2BFromBytes<TPM2B_MAX_BUFFER>(label);
    auto expectedSecret = BytesFromHexString(testCase.sharedSecretHex);

    // CryptoCommon_SecretEncrypt/Decrypt take a whole OBJECT but only use the key material.
    // Mock out the unused parts.
    OBJECT key = OBJECT{
        .attributes    = {},
        .publicArea    = pub,
        .sensitive     = priv,
        .qualifiedName = {},
        .evictHandle   = TPM_RH_NULL,
        .name          = {},
        .hierarchy     = TPM_RH_NULL,
    };

    // TODO: Incorporate OAEPSalt and use it to test a derandomized version of
    // CryptSecretEncrypt for RSA (requires a refactor)
    // For now, just do a consistency check (make sure that encryption followed by decryption works).
    // This uses the default DRBG and thus requires it to be instantiated.
    CryptoRand_LibStartup();
    TPM2B_DATA             secret2b;
    TPM2B_ENCRYPTED_SECRET ciphertext2b;
    ASSERT_TPM_RC_SUCCESS(
        CryptoCommon_SecretEncrypt(&key, &label2b.b, &secret2b, &ciphertext2b));
    auto encryptedSecret = BytesFromTPM2B(secret2b.b);
    // Decrypt the shared secret from the ciphertext we just produced.
    EXPECT_TPM_RC_SUCCESS(
        CryptoCommon_SecretDecrypt(&key, NULL, &label2b.b, &ciphertext2b, &secret2b));
    auto decryptedSecret = BytesFromTPM2B(secret2b.b);
    EXPECT_EQ(decryptedSecret, encryptedSecret);

    // Decrypt the shared secret from the ciphertext in the test case, and
    // compare it to the expected secret in the test case.
    ciphertext2b = TPM2BFromBytes<TPM2B_ENCRYPTED_SECRET>(
        BytesFromHexString(testCase.ciphertextHex));
    ASSERT_TPM_RC_SUCCESS(
        CryptoCommon_SecretDecrypt(&key, NULL, &label2b.b, &ciphertext2b, &secret2b));
    decryptedSecret = BytesFromTPM2B(secret2b.b);
    EXPECT_EQ(decryptedSecret, expectedSecret) << "Test vector";
}

std::vector<TestCaseRsa> LoadTestVectorRSA(const std::string& path)
{
    std::ifstream            testVectorFile(path);
    json                     json = json::parse(testVectorFile,
                            /* parser_callback= */ nullptr,
                            /* allow_exceptions= */ true,
                            /* allow_comments= */ true);

    std::vector<TestCaseRsa> result;

    for(const auto& testCase : json)
    {
        result.emplace_back(TestCaseRsa{
            .name            = testCase["Name"],
            .publicHex       = testCase["Public"],
            .privateHex      = testCase["Sensitive"],
            .label           = testCase["Label"],
            .sharedSecretHex = testCase["SharedSecret"],
            .ciphertextHex   = testCase["Ciphertext"],
        });
    }

    return result;
}

INSTANTIATE_TEST_SUITE_P(
    /* no prefix */,
    LabeledKemTestRsa,
    ::testing::ValuesIn(LoadTestVectorRSA("labeled_kem_rsa.jsonc")));

TEST(LabeledKemNullNameAlgTest, RsaRejectsNullNameAlg)
{
    auto testCases = LoadTestVectorRSA("labeled_kem_rsa.jsonc");
    ASSERT_FALSE(testCases.empty());
    const auto& testCase = testCases.front();
    ExpectNullNameAlgRejected(testCase.publicHex,
                              testCase.privateHex,
                              testCase.label,
                              testCase.ciphertextHex,
                              TPM_RC_SCHEME);
}

#endif  // ALG_RSA

#if ALG_ECC

struct TestCaseEcc
{
    // Unique name for the test case.
    std::string name;
    // The full serialized TPMT_PUBLIC (hex-encoded)
    std::string publicHex;
    // The full serialized TPMT_SENSITIVE (hex-encoded)
    std::string privateHex;
    // The label (used as-is, NOT hex-encoded)
    std::string label;
    // The ephemeral private key (hex-encoded)
    std::string ephemeralPrivateHex;
    // The shared secret (hex-encoded)
    std::string sharedSecretHex;
    // The ciphertext (hex-encoded)
    std::string ciphertextHex;
};

// Overriding PrintTo customizes the name of each test case.
void PrintTo(const TestCaseEcc& p, ::std::ostream* os)
{
    *os << p.name;
}

// LabeledKemTestEcc is a parameterized test, parameterized on the type
// TestCaseEcc, to allow each case in the JSON file to be reported as its own
// subtest.
class LabeledKemTestEcc : public ::testing::TestWithParam<TestCaseEcc>
{
};

TEST_P(LabeledKemTestEcc, KAT)
{
    TestCaseEcc testCase = GetParam();

    auto        pub = FromBytes<TPMT_PUBLIC>(BytesFromHexString(testCase.publicHex));
    auto priv = FromBytes<TPMT_SENSITIVE>(BytesFromHexString(testCase.privateHex));
    std::vector<unsigned char> label(testCase.label.begin(), testCase.label.end());
    label.push_back(0x00);
    auto label2b         = TPM2BFromBytes<TPM2B_MAX_BUFFER>(label);
    auto ephemeralPriv2b = TPM2BFromBytes<TPM2B_ECC_PARAMETER>(
        BytesFromHexString(testCase.ephemeralPrivateHex));
    auto expectedSecret     = BytesFromHexString(testCase.sharedSecretHex);
    auto expectedCiphertext = BytesFromHexString(testCase.ciphertextHex);

    // CryptoCommon_SecretDecrypt takes a whole OBJECT but only uses the key material.
    // Mock out the unused parts.
    OBJECT key = OBJECT{
        .attributes    = {},
        .publicArea    = pub,
        .sensitive     = priv,
        .qualifiedName = {},
        .evictHandle   = TPM_RH_NULL,
        .name          = {},
        .hierarchy     = TPM_RH_NULL,
    };

    // This uses the default DRBG and thus requires it to be instantiated.
    CryptoRand_LibStartup();

    // Recover the ephemeral public key from the ephemeral private key.
    TPMS_ECC_POINT ephemeralPub;
    ASSERT_TPM_RC_SUCCESS(CryptoEcc_PointMultiply(
        &ephemeralPub, pub.parameters.eccDetail.curveID, NULL, &ephemeralPriv2b));

    // Encapsulate (using the ephemeral key from the test case), and compare
    // both the shared secret and the ciphertext to that of the test case.
    TPM2B_ENCRYPTED_SECRET ciphertext2b;
    TPM2B_DATA             secret2b;
    LabeledKemEcc_Internal_EncapsulateDerandomized(&key,
                                                   pub.parameters.eccDetail.curveID,
                                                   pub.nameAlg,
                                                   &label2b.b,
                                                   &ephemeralPub,
                                                   &ephemeralPriv2b,
                                                   &secret2b,
                                                   &ciphertext2b);
    auto encryptedSecret = BytesFromTPM2B(secret2b.b);
    EXPECT_EQ(encryptedSecret, expectedSecret);
    auto encryptedCiphertext = BytesFromTPM2B(ciphertext2b.b);
    EXPECT_EQ(encryptedCiphertext, expectedCiphertext);

    // Decrypt the shared secret from the ciphertext in the test case, and
    // compare it to the expected secret in the test case.
    ciphertext2b = TPM2BFromBytes<TPM2B_ENCRYPTED_SECRET>(expectedCiphertext);
    ASSERT_TPM_RC_SUCCESS(
        CryptoCommon_SecretDecrypt(&key, NULL, &label2b.b, &ciphertext2b, &secret2b));
    auto decryptedSecret = BytesFromTPM2B(secret2b.b);
    EXPECT_EQ(decryptedSecret, expectedSecret);
}

std::vector<TestCaseEcc> LoadTestVectorECC(const std::string& path)
{
    std::ifstream            testVectorFile(path);
    json                     json = json::parse(testVectorFile,
                            /* parser_callback= */ nullptr,
                            /* allow_exceptions= */ true,
                            /* allow_comments= */ true);

    std::vector<TestCaseEcc> result;

    for(const auto& testCase : json)
    {
        std::string name = testCase["Name"];
        // Filter out unsupported keys.
#  if !ECC_NIST_P256
        if(name.find("P256") != std::string::npos)
        {
            continue;
        }
#  endif
#  if !ECC_NIST_P384
        if(name.find("P384") != std::string::npos)
        {
            continue;
        }
#  endif
#  if !ECC_NIST_P521
        if(name.find("P521") != std::string::npos)
        {
            continue;
        }
#  endif
#  if !ALG_ECMQV
        if(name.find("ECMQV") != std::string::npos)
        {
            continue;
        }
#  endif
#  if !ALG_ECDH
        if(name.find("ECDH") != std::string::npos)
        {
            continue;
        }
#  endif

        result.emplace_back(TestCaseEcc{
            .name                = name,
            .publicHex           = testCase["Public"],
            .privateHex          = testCase["Sensitive"],
            .label               = testCase["Label"],
            .ephemeralPrivateHex = testCase["EphemeralPrivate"],
            .sharedSecretHex     = testCase["SharedSecret"],
            .ciphertextHex       = testCase["Ciphertext"],
        });
    }

    return result;
}

INSTANTIATE_TEST_SUITE_P(
    /* no prefix */,
    LabeledKemTestEcc,
    ::testing::ValuesIn(LoadTestVectorECC("labeled_kem_ecc.jsonc")));

TEST(LabeledKemNullNameAlgTest, EccRejectsNullNameAlg)
{
    auto testCases = LoadTestVectorECC("labeled_kem_ecc.jsonc");
    ASSERT_FALSE(testCases.empty());
    const auto& testCase = testCases.front();

    OBJECT      key;
    ExpectNullNameAlgRejected(testCase.publicHex,
                              testCase.privateHex,
                              testCase.label,
                              testCase.ciphertextHex,
                              TPM_RC_HASH,
                              &key);

    auto label2b         = MakeNullTerminatedLabel(testCase.label);
    auto ephemeralPriv2b = TPM2BFromBytes<TPM2B_ECC_PARAMETER>(
        BytesFromHexString(testCase.ephemeralPrivateHex));
    TPMS_ECC_POINT ephemeralPub;
    ASSERT_TPM_RC_SUCCESS(
        CryptoEcc_PointMultiply(&ephemeralPub,
                                key.publicArea.parameters.eccDetail.curveID,
                                NULL,
                                &ephemeralPriv2b));

    TPM2B_DATA             secret2b;
    TPM2B_ENCRYPTED_SECRET ciphertext2b;
    EXPECT_EQ(LabeledKemEcc_Internal_EncapsulateDerandomized(
                  &key,
                  key.publicArea.parameters.eccDetail.curveID,
                  key.publicArea.nameAlg,
                  &label2b.b,
                  &ephemeralPub,
                  &ephemeralPriv2b,
                  &secret2b,
                  &ciphertext2b),
              TPM_RC_HASH);
}

#endif  // ALG_ECC

#if ALG_MLKEM

struct TestCaseMlkem
{
    // Unique name for the test case.
    std::string name;
    // The full serialized TPMT_PUBLIC (hex-encoded)
    std::string publicHex;
    // The full serialized TPMT_SENSITIVE (hex-encoded)
    std::string privateHex;
    // The label (used as-is, NOT hex-encoded)
    std::string label;
    // The fixed randomness for derandomized encapsulation.
    std::string randomnessHex;
    // The shared secret (hex-encoded)
    std::string sharedSecretHex;
    // The ciphertext (hex-encoded)
    std::string ciphertextHex;
};

// Overriding PrintTo customizes the name of each test case.
void PrintTo(const TestCaseMlkem& p, ::std::ostream* os)
{
    *os << p.name;
}

// LabeledKemTestMlkem is a parameterized test, parameterized on the type
// TestCaseMlkem, to allow each case in the JSON file to be reported as its own
// subtest.
class LabeledKemTestMlkem : public ::testing::TestWithParam<TestCaseMlkem>
{
};

TEST_P(LabeledKemTestMlkem, KAT)
{
    TestCaseMlkem testCase = GetParam();

    auto pub  = FromBytes<TPMT_PUBLIC>(BytesFromHexString(testCase.publicHex));
    auto priv = FromBytes<TPMT_SENSITIVE>(BytesFromHexString(testCase.privateHex));
    std::vector<unsigned char> label(testCase.label.begin(), testCase.label.end());
    label.push_back(0x00);
    auto label2b = TPM2BFromBytes<TPM2B_MAX_BUFFER>(label);
    auto randomness2b =
        TPM2BFromBytes<TPM2B_MAX_BUFFER>(BytesFromHexString(testCase.randomnessHex));
    auto expectedSecret     = BytesFromHexString(testCase.sharedSecretHex);
    auto expectedCiphertext = BytesFromHexString(testCase.ciphertextHex);

    // Encapsulate (using the fixed randomness from the test case), and compare
    // both the shared secret and the ciphertext to that of the test case.
    TPM2B_ENCRYPTED_SECRET ciphertext2b;
    TPM2B_DATA             secret2b;
    ASSERT_TPM_RC_SUCCESS(LabeledKemMlkem_Internal_EncapsulateDerandomized(
        &pub.unique.mlkem,
        pub.parameters.mlkemDetail.parameterSet,
        pub.nameAlg,
        &label2b.b,
        &randomness2b.b,
        &secret2b,
        &ciphertext2b));
    auto encryptedSecret = BytesFromTPM2B(secret2b.b);
    EXPECT_EQ(encryptedSecret, expectedSecret);
    auto encryptedCiphertext = BytesFromTPM2B(ciphertext2b.b);
    EXPECT_EQ(encryptedCiphertext, expectedCiphertext);

    // Decapsulate the shared secret from the ciphertext in the test case, and
    // compare it to the expected secret in the test case.
    ciphertext2b = TPM2BFromBytes<TPM2B_ENCRYPTED_SECRET>(expectedCiphertext);
    ASSERT_TPM_RC_SUCCESS(
        LabeledKemMlkem_Decapsulate(&priv.sensitive.mlkem,
                                    &pub.unique.mlkem,
                                    pub.parameters.mlkemDetail.parameterSet,
                                    pub.nameAlg,
                                    &label2b.b,
                                    &ciphertext2b,
                                    &secret2b));
    auto decryptedSecret = BytesFromTPM2B(secret2b.b);
    EXPECT_EQ(decryptedSecret, expectedSecret);
}

std::vector<TestCaseMlkem> LoadTestVectorMLKEM(const std::string& path)
{
    std::ifstream              testVectorFile(path);
    json                       json = json::parse(testVectorFile,
                            /* parser_callback= */ nullptr,
                            /* allow_exceptions= */ true,
                            /* allow_comments= */ true);

    std::vector<TestCaseMlkem> result;

    for(const auto& testCase : json)
    {
        result.emplace_back(TestCaseMlkem{
            .name            = testCase["Name"],
            .publicHex       = testCase["Public"],
            .privateHex      = testCase["Sensitive"],
            .label           = testCase["Label"],
            .randomnessHex   = testCase["Randomness"],
            .sharedSecretHex = testCase["SharedSecret"],
            .ciphertextHex   = testCase["Ciphertext"],
        });
    }

    return result;
}

INSTANTIATE_TEST_SUITE_P(
    /* no prefix */,
    LabeledKemTestMlkem,
    ::testing::ValuesIn(LoadTestVectorMLKEM("labeled_kem_mlkem.jsonc")));

TEST(LabeledKemNullNameAlgTest, MlkemRejectsNullNameAlg)
{
    auto testCases = LoadTestVectorMLKEM("labeled_kem_mlkem.jsonc");
    ASSERT_FALSE(testCases.empty());
    const auto& testCase = testCases.front();

    OBJECT      key;
    ExpectNullNameAlgRejected(testCase.publicHex,
                              testCase.privateHex,
                              testCase.label,
                              testCase.ciphertextHex,
                              TPM_RC_HASH,
                              &key);

    auto label2b = MakeNullTerminatedLabel(testCase.label);
    auto randomness2b =
        TPM2BFromBytes<TPM2B_MAX_BUFFER>(BytesFromHexString(testCase.randomnessHex));
    TPM2B_DATA             secret2b;
    TPM2B_ENCRYPTED_SECRET ciphertext2b;
    EXPECT_EQ(LabeledKemMlkem_Internal_EncapsulateDerandomized(
                  &key.publicArea.unique.mlkem,
                  key.publicArea.parameters.mlkemDetail.parameterSet,
                  key.publicArea.nameAlg,
                  &label2b.b,
                  &randomness2b.b,
                  &secret2b,
                  &ciphertext2b),
              TPM_RC_HASH);
}

#endif  // ALG_MLKEM
