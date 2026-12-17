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
}
// C++ header that includes C headers
#include "tpm_tests_util.h"

// restore googletest's FAIL macro
#undef FAIL
#define FAIL() GTEST_FAIL()

namespace
{
using nlohmann::json;
}

struct TestCase
{
    // Unique name for the test case.
    std::string name;
    // Hash alg to use with KDFa.
    TPM_ALG_ID alg;
    // Number of bits to request from KDFa.
    UINT32 bits;
    // The key material (hex-encoded)
    std::string keyHex;
    // The label (used as-is, NOT hex-encoded)
    std::string label;
    // The contextU value (hex-encoded)
    std::string contextUHex;
    // The contextV value (hex-encoded)
    std::string contextVHex;
    // The expected output (hex-encoded)
    std::string expectedOutputHex;
};

// Overriding PrintTo customizes the name of each test case.
// By default it will print something like:
//   ...
//   Start 100: KdfaTest/KdfaTest.KAT/200-byte object <hex dump>
//   ...
// With this override, googletest will print:
//   ...
//   KdfaTest.KAT/67_SHA384_629
//   ...
void PrintTo(const TestCase& p, ::std::ostream* os)
{
    *os << p.name;
}

// KdfaTest is a parameterized test, parameterized on the type TestCase, to
// allow each case in the JSON file to be reported as its own subtest.
class KdfaTest : public ::testing::TestWithParam<TestCase>
{
};

TEST_P(KdfaTest, KAT)
{
    TestCase testCase = GetParam();

    if(!CryptoHash_IsValidAlg(testCase.alg, false))
    {
        GTEST_SKIP() << "Skipping because hash alg " << testCase.alg
                     << " is not supported.";
    }

    auto key2b =
        TPM2BFromBytes<TPM2B_MAX_BUFFER>(BytesFromHexString(testCase.keyHex));
    auto label2b = TPM2BFromBytes<TPM2B_MAX_BUFFER>(
        std::vector<unsigned char>(testCase.label.begin(), testCase.label.end()));
    auto contextU2B =
        TPM2BFromBytes<TPM2B_MAX_BUFFER>(BytesFromHexString(testCase.contextUHex));
    auto contextV2B =
        TPM2BFromBytes<TPM2B_MAX_BUFFER>(BytesFromHexString(testCase.contextVHex));
    auto expectedOutput = BytesFromHexString(testCase.expectedOutputHex);
    std::vector<unsigned char> output(MAX_DIGEST_BUFFER);

    UINT16                     outputSize = CryptoKdf_KDFa(testCase.alg,
                                       &key2b.b,
                                       &label2b.b,
                                       &contextU2B.b,
                                       &contextV2B.b,
                                       testCase.bits,
                                       output.data(),
                                       NULL,
                                       0);
    ASSERT_NE(outputSize, 0);
    output.resize(outputSize);

    // The implementation of KDFA in Kdf.c explains that masking off bits is
    // not currently supportable, and that it is up to the caller to do so.
    int bitsToMask = output.size() * 8 - testCase.bits;
    ASSERT_TRUE(bitsToMask < 8);
    output[0] &= (0xFF >> bitsToMask);

    EXPECT_EQ(output, expectedOutput);
}

std::vector<TestCase> LoadTestVector(const std::string& path)
{
    std::ifstream         testVectorFile(path);
    json                  json = json::parse(testVectorFile,
                            /* parser_callback= */ nullptr,
                            /* allow_exceptions= */ true,
                            /* allow_comments= */ true);

    std::vector<TestCase> result;

    for(const auto& testCase : json)
    {
        result.emplace_back(TestCase{
            .name              = testCase["Name"],
            .alg               = (TPM_ALG_ID)testCase["HashAlg"],
            .bits              = (UINT32)testCase["Bits"],
            .keyHex            = testCase["InputKeyingMaterial"],
            .label             = testCase["Label"],
            .contextUHex       = testCase["ContextU"],
            .contextVHex       = testCase["ContextV"],
            .expectedOutputHex = testCase["Result"],
        });
    }

    return result;
}

INSTANTIATE_TEST_SUITE_P(
    /* no prefix */, KdfaTest, ::testing::ValuesIn(LoadTestVector("kdfa.jsonc")));
