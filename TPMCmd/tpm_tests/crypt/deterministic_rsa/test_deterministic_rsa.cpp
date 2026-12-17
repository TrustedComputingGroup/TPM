// Include most C++ headers, then include TPM reference code C headers.
// https://stackoverflow.com/questions/69644782/extern-c-before-or-after-library-header-includes

#include <vector>
#include <string>
#include <string_view>
#include <span>
#include <fstream>
#include <nlohmann/json.hpp>
#include <gtest/gtest.h>

#include <openssl/bn.h>
#include <openssl/evp.h>
#include <openssl/x509.h>
#include <openssl/core_names.h>

// Undefine the FAIL macro from googletest because it conflicts with TPM. We will restore it below.
#undef FAIL
extern "C"
{
#include "TpmConfiguration/TpmProfile.h"
#include "Tpm.h"
#include "Ossl/DeterministicRsa.h"
}
// C++ header that includes C headers
#include "tpm_tests_util.h"

// restore googletest's FAIL macro
#undef FAIL
#define FAIL() GTEST_FAIL()

namespace
{
using nlohmann::json;

// Compares a TPM2B_PRIVATE_KEY_RSA (big-endian prime P) to primes P and Q
// from the PKCS#8 DER private key and returns true if it matches one of them.
bool CompareRsaPrivateKeyToPkcs8(const TPM2B_PRIVATE_KEY_RSA&   privateKey,
                                 std::span<const unsigned char> pkcs8Der)
{
    const unsigned char* p = pkcs8Der.data();
    PKCS8_PRIV_KEY_INFO* p8 =
        d2i_PKCS8_PRIV_KEY_INFO(nullptr, &p, static_cast<long>(pkcs8Der.size()));
    if(!p8)
    {
        return false;
    }

    EVP_PKEY* pkey = EVP_PKCS82PKEY(p8);
    PKCS8_PRIV_KEY_INFO_free(p8);
    if(!pkey)
    {
        return false;
    }

    BIGNUM* bn_p    = nullptr;
    BIGNUM* bn_q    = nullptr;
    bool    matches = false;

    if(EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_RSA_FACTOR1, &bn_p)
       && EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_RSA_FACTOR2, &bn_q))
    {
        BIGNUM* bn_priv = BN_bin2bn(privateKey.t.buffer, privateKey.t.size, nullptr);
        if(bn_priv)
        {
            matches = (BN_cmp(bn_priv, bn_p) == 0 || BN_cmp(bn_priv, bn_q) == 0);
            BN_free(bn_priv);
        }
    }

    BN_free(bn_p);
    BN_free(bn_q);
    EVP_PKEY_free(pkey);

    return matches;
}

// Compares a TPM2B_PUBLIC_KEY_RSA (big-endian modulus N) to modulus N from the PKCS#8 DER private key.
bool CompareRsaPublicKeyToPkcs8(const TPM2B_PUBLIC_KEY_RSA&    publicKey,
                                std::span<const unsigned char> pkcs8Der)
{
    const unsigned char* p = pkcs8Der.data();
    PKCS8_PRIV_KEY_INFO* p8 =
        d2i_PKCS8_PRIV_KEY_INFO(nullptr, &p, static_cast<long>(pkcs8Der.size()));
    if(!p8)
    {
        return false;
    }

    EVP_PKEY* pkey = EVP_PKCS82PKEY(p8);
    PKCS8_PRIV_KEY_INFO_free(p8);
    if(!pkey)
    {
        return false;
    }

    BIGNUM* bn_n    = nullptr;
    bool    matches = false;

    if(EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_RSA_N, &bn_n))
    {
        BIGNUM* bn_pub = BN_bin2bn(publicKey.t.buffer, publicKey.t.size, nullptr);
        if(bn_pub)
        {
            matches = (BN_cmp(bn_pub, bn_n) == 0);
            BN_free(bn_pub);
        }
    }

    BN_free(bn_n);
    EVP_PKEY_free(pkey);

    return matches;
}

}  // namespace

#if ALG_RSA

struct TestCase
{
    // Unique name for the test case.
    std::string name;
    // Number of bits for the RSA key.
    UINT32 bits;
    // Base64-encoded seed.
    std::string seedBase64;
    // Base64-encoded PKCS8 RSA private key.
    std::string pkcs8PrivBase64;
};

// Overriding PrintTo customizes the name of each test case.
void PrintTo(const TestCase& p, ::std::ostream* os)
{
    *os << p.name;
}

// Parameterized test fixture for Deterministic RSA KAT.
class DeterministicRsaTest : public ::testing::TestWithParam<TestCase>
{
};

TEST_P(DeterministicRsaTest, KAT)
{
    TestCase          testCase = GetParam();

    TPMI_RSA_KEY_BITS bits     = static_cast<TPMI_RSA_KEY_BITS>(testCase.bits);
    TPM2B_MAX_BUFFER  seed =
        TPM2BFromBytes<TPM2B_MAX_BUFFER>(Base64Decode(testCase.seedBase64));
    std::vector<unsigned char> pkcs8Der = Base64Decode(testCase.pkcs8PrivBase64);

    TPM2B_PUBLIC_KEY_RSA       publicKey{};
    TPM2B_PRIVATE_KEY_RSA      privateKey{};

    if(testCase.bits > MAX_RSA_KEY_BITS)
    {
        EXPECT_EQ(
            DeterministicRsa_GenerateKeypair(&seed.b, bits, &publicKey, &privateKey),
            TPM_RC_RANGE);
        GTEST_SKIP() << "Key size " << testCase.bits << " exceeds MAX_RSA_KEY_BITS ("
                     << MAX_RSA_KEY_BITS << ")";
    }

    ASSERT_TPM_RC_SUCCESS(
        DeterministicRsa_GenerateKeypair(&seed.b, bits, &publicKey, &privateKey));

    EXPECT_TRUE(CompareRsaPublicKeyToPkcs8(publicKey, pkcs8Der));
    EXPECT_TRUE(CompareRsaPrivateKeyToPkcs8(privateKey, pkcs8Der));
}

std::vector<TestCase> LoadTestVector(const std::string& path)
{
    std::ifstream testVectorFile(path);
    if(!testVectorFile.is_open())
    {
        return {};
    }

    json json = json::parse(testVectorFile,
                            /* parser_callback= */ nullptr,
                            /* allow_exceptions= */ false,
                            /* allow_comments= */ true);
    if(json.is_discarded() || !json.is_array())
    {
        return {};
    }

    std::vector<TestCase> result;
    for(size_t i = 0; i < json.size(); ++i)
    {
        const auto& testCase = json[i];
        std::string name     = "case_" + std::to_string(i) + "_"
                           + std::to_string(testCase.value("bits", 0u));
        result.emplace_back(TestCase{
            .name            = name,
            .bits            = testCase["bits"].get<UINT32>(),
            .seedBase64      = testCase["seed"].get<std::string>(),
            .pkcs8PrivBase64 = testCase["private_key_pkcs8"].get<std::string>(),
        });
    }

    return result;
}

INSTANTIATE_TEST_SUITE_P(
    /* no prefix */,
    DeterministicRsaTest,
    ::testing::ValuesIn(LoadTestVector("deterministic_rsa.jsonc")));

#endif  // ALG_RSA
