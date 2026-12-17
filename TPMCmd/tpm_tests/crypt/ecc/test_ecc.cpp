// Include most C++ headers, then include TPM reference code C headers.
// https://stackoverflow.com/questions/69644782/extern-c-before-or-after-library-header-includes

#include <cstdint>
#include <ostream>
#include <string>
#include <utility>
#include <vector>
#include <gtest/gtest.h>

// Undefine the FAIL macro from googletest because it conflicts with TPM. We will restore it below.
#undef FAIL
extern "C"
{
#include "TpmConfiguration/TpmProfile.h"
#include "Tpm.h"
#include "CryptoEcc_Interface.h"
}
// C++ header that includes C headers
#include "tpm_tests_util.h"

// restore googletest's FAIL macro
#undef FAIL
#define FAIL() GTEST_FAIL()

#if ALG_ECC

namespace
{

// Helper for pretty-printing ECC curve names.
std::string CurveName(TPM_ECC_CURVE curveId)
{
    switch(curveId)
    {
        case TPM_ECC_NIST_P192:
            return "P192";
        case TPM_ECC_NIST_P224:
            return "P224";
        case TPM_ECC_NIST_P256:
            return "P256";
        case TPM_ECC_NIST_P384:
            return "P384";
        case TPM_ECC_NIST_P521:
            return "P521";
        default:
            return "Curve" + std::to_string(curveId);
    }
}

// Wrapper type so C++ argument-dependent lookup resolves PrintTo for parameterized test naming.
struct TpmEccCurve
{
    TPM_ECC_CURVE id;
};

// Overriding PrintTo customizes the name of each test case.
void PrintTo(const TpmEccCurve& curve, ::std::ostream* os)
{
    *os << CurveName(curve.id);
}

// TestTpmEccNistCurve is a parameterized test, parameterized on TpmEccCurve.
class TestTpmEccNistCurve : public ::testing::TestWithParam<TpmEccCurve>
{
};

// Generates a general-purpose (NULL scheme, sign|decrypt) ECC key of the
// specified curve.
OBJECT GenerateEccKey(TPM_ECC_CURVE curveId)
{
    OBJECT key;
    key.publicArea = TPMT_PUBLIC{
        .type             = TPM_ALG_ECC,
        .nameAlg          = TPM_ALG_SHA256,
        .objectAttributes = TPMA_OBJECT_sign | TPMA_OBJECT_decrypt,
        .authPolicy       = {},
        .parameters =
            {
                .eccDetail =
                    TPMS_ECC_PARMS{
                        .symmetric =
                            {
                                .algorithm = TPM_ALG_NULL,
                                .keyBits   = {},
                                .mode      = {},
                            },
                        .scheme =
                            {
                                .scheme  = TPM_ALG_NULL,
                                .details = {},
                            },
                        .curveID = curveId,
                        .kdf =
                            {
                                .scheme  = TPM_ALG_NULL,
                                .details = {},
                            },
                    },
            },
        .unique = {},
    };

    EXPECT_TPM_RC_SUCCESS(
        CryptoEcc_GenerateKey(&key.publicArea, &key.sensitive, nullptr));
    return key;
}

#  if ALG_ECDSA
// Sign and verify with key 1, and check that verification with key2 fails with RC_SIGNATURE.
void VerifyEcdsaRoundTrip(OBJECT& key1, OBJECT& key2)
{
    TPM2B_DIGEST digest =
        TPM2BFromBytes<TPM2B_DIGEST>(std::vector<unsigned char>(32, 0x42));

    TPMT_ECC_SCHEME scheme{
        .scheme  = TPM_ALG_ECDSA,
        .details = {.ecdsa = {.hashAlg = TPM_ALG_SHA256}},
    };

    TPMT_SIGNATURE sig{
        .sigAlg = TPM_ALG_ECDSA,
        .signature =
            {
                .ecdsa =
                    {
                        .hash       = TPM_ALG_SHA256,
                        .signatureR = {},
                        .signatureS = {},
                    },
            },
    };

    ASSERT_EQ(CryptoEcc_Sign(&sig, &key1, &digest, &scheme, nullptr), TPM_RC_SUCCESS);

    EXPECT_TPM_RC_SUCCESS(CryptoEcc_ValidateSignature(&sig, &key1, &digest));
    EXPECT_EQ(CryptoEcc_ValidateSignature(&sig, &key2, &digest), TPM_RC_SIGNATURE);
}
#  endif  // ALG_ECDSA

#  if ALG_ECDH
// Performs ECDH(key1, key2) and ECDH(key2, key1) and checks for consistency.
void VerifyEcdhConsistency(OBJECT& key1, OBJECT& key2)
{
    TPM_ECC_CURVE curveId = key1.publicArea.parameters.eccDetail.curveID;

    // ECDH(key1, key2)
    TPMS_ECC_POINT shared1 = {};
    EXPECT_TPM_RC_SUCCESS(CryptoEcc_PointMultiply(&shared1,
                                                  curveId,
                                                  &key2.publicArea.unique.ecc,
                                                  &key1.sensitive.sensitive.ecc));

    // ECDH(key2, key1), should match above
    TPMS_ECC_POINT shared2 = {};
    EXPECT_TPM_RC_SUCCESS(CryptoEcc_PointMultiply(&shared2,
                                                  curveId,
                                                  &key1.publicArea.unique.ecc,
                                                  &key2.sensitive.sensitive.ecc));

    EXPECT_EQ(BytesFromTPM2B(shared1.x.b), BytesFromTPM2B(shared2.x.b));
    EXPECT_EQ(BytesFromTPM2B(shared1.y.b), BytesFromTPM2B(shared2.y.b));

    // ECDH(key1, key1), should not match the others
    TPMS_ECC_POINT shared3 = {};
    EXPECT_TPM_RC_SUCCESS(CryptoEcc_PointMultiply(&shared3,
                                                  curveId,
                                                  &key1.publicArea.unique.ecc,
                                                  &key1.sensitive.sensitive.ecc));

    EXPECT_NE(BytesFromTPM2B(shared3.x.b), BytesFromTPM2B(shared1.x.b));
    EXPECT_NE(BytesFromTPM2B(shared3.y.b), BytesFromTPM2B(shared1.y.b));
}
#  endif  // ALG_ECDH

std::vector<TpmEccCurve> SupportedNistCurves()
{
    std::vector<TpmEccCurve> curves;
#  if ECC_NIST_P192
    curves.push_back({.id = TPM_ECC_NIST_P192});
#  endif
#  if ECC_NIST_P224
    curves.push_back({.id = TPM_ECC_NIST_P224});
#  endif
#  if ECC_NIST_P256
    curves.push_back({.id = TPM_ECC_NIST_P256});
#  endif
#  if ECC_NIST_P384
    curves.push_back({.id = TPM_ECC_NIST_P384});
#  endif
#  if ECC_NIST_P521
    curves.push_back({.id = TPM_ECC_NIST_P521});
#  endif
    return curves;
}

TEST_P(TestTpmEccNistCurve, KeyGenSignAndEcdh)
{
    // This uses the default DRBG and thus requires it to be instantiated.
    ASSERT_TRUE(CryptoRand_LibStartup());

    // Generate 2 keys on the given curve and make sure they are different.
    const TPM_ECC_CURVE curveId = GetParam().id;
    OBJECT              key1    = GenerateEccKey(curveId);
    OBJECT              key2    = GenerateEccKey(curveId);

    const std::pair<std::vector<unsigned char>, std::vector<unsigned char>> pub1{
        BytesFromTPM2B(key1.publicArea.unique.ecc.x.b),
        BytesFromTPM2B(key1.publicArea.unique.ecc.y.b),
    };
    const std::pair<std::vector<unsigned char>, std::vector<unsigned char>> pub2{
        BytesFromTPM2B(key2.publicArea.unique.ecc.x.b),
        BytesFromTPM2B(key2.publicArea.unique.ecc.y.b),
    };
    EXPECT_NE(pub1, pub2);
    EXPECT_NE(BytesFromTPM2B(key1.sensitive.sensitive.ecc.b),
              BytesFromTPM2B(key2.sensitive.sensitive.ecc.b));

#  if ALG_ECDSA
    VerifyEcdsaRoundTrip(key1, key2);
#  endif  // ALG_ECDSA

#  if ALG_ECDH
    VerifyEcdhConsistency(key1, key2);
#  endif  // ALG_ECDH
}

INSTANTIATE_TEST_SUITE_P(
    /* no prefix */, TestTpmEccNistCurve, ::testing::ValuesIn(SupportedNistCurves()));
}  // namespace

#endif  // ALG_ECC
