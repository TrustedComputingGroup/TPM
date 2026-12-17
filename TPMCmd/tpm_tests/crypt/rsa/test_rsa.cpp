// Include most C++ headers, then include TPM reference code C headers.
// https://stackoverflow.com/questions/69644782/extern-c-before-or-after-library-header-includes

#include <cstdint>
#include <string>
#include <vector>
#include <gtest/gtest.h>

// Undefine the FAIL macro from googletest because it conflicts with TPM. We will restore it below.
#undef FAIL
extern "C"
{
#include "TpmConfiguration/TpmProfile.h"
#include "Tpm.h"
#include "CryptoRsa_Interface.h"
}
// C++ header that includes C headers
#include "tpm_tests_util.h"

// restore googletest's FAIL macro
#undef FAIL
#define FAIL() GTEST_FAIL()

#if ALG_RSA

namespace
{

// TestTpmRsa is a parameterized test, parameterized on the key size.
class TestTpmRsa : public ::testing::TestWithParam<uint16_t>
{
};

// Generates a general-purpose (NULL scheme, sign|decrypt) RSA key of the
// specified size.
OBJECT GenerateRsaKey(UINT16 keyBits)
{
    OBJECT key;
    key.publicArea = TPMT_PUBLIC{
        .type             = TPM_ALG_RSA,
        .nameAlg          = TPM_ALG_SHA256,
        .objectAttributes = TPMA_OBJECT_sign | TPMA_OBJECT_decrypt,
        .authPolicy       = {},
        .parameters =
            {
                .rsaDetail =
                    TPMS_RSA_PARMS{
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
                        .keyBits  = keyBits,
                        .exponent = 0,
                    },
            },
        .unique = {},
    };

    EXPECT_TPM_RC_SUCCESS(
        CryptoRsa_GenerateKey(&key.publicArea, &key.sensitive, nullptr));
    return key;
}

// Signs and verifies with key1, and checks that verification with key2 returns RC_SIGNATURE.
void VerifySignRoundTrip(OBJECT& key1, OBJECT& key2, TPMI_ALG_SIG_SCHEME sigAlg)
{
    // Placeholder digest for signing.
    TPM2B_DIGEST digest =
        TPM2BFromBytes<TPM2B_DIGEST>(std::vector<unsigned char>(32, 0x42));

    // Because the key doesn't have a scheme on it, the TPMT_SIGNATURE tells
    // CryptoRsa_Sign what to use.
    TPMT_SIGNATURE sig =
        (sigAlg == TPM_ALG_RSAPSS)
            ? TPMT_SIGNATURE{
                  .sigAlg    = sigAlg,
                  .signature = {.rsapss = {.hash = TPM_ALG_SHA256, .sig = {}}},
              }
            : TPMT_SIGNATURE{
                  .sigAlg    = sigAlg,
                  .signature = {.rsassa = {.hash = TPM_ALG_SHA256, .sig = {}}},
              };

    // Create the signature.
    ASSERT_EQ(CryptoRsa_Sign(&sig, &key1, &digest, nullptr), TPM_RC_SUCCESS);

    // CryptoRsa_ValidateSignature may modify sig in place, so make a copy each time.
    TPMT_SIGNATURE sigCopyHappy = sig;
    EXPECT_TPM_RC_SUCCESS(CryptoRsa_ValidateSignature(&sigCopyHappy, &key1, &digest));
    TPMT_SIGNATURE sigCopyWrongKey = sig;
    EXPECT_EQ(CryptoRsa_ValidateSignature(&sigCopyWrongKey, &key2, &digest),
              TPM_RC_SIGNATURE);
    TPMT_SIGNATURE sigCopyEmptyDigest = sig;
    TPM2B_DIGEST   emptyDigest        = {};
    EXPECT_EQ(CryptoRsa_ValidateSignature(&sigCopyEmptyDigest, &key1, &emptyDigest),
              TPM_RC_SIGNATURE);
}

// Encrypts and decrypts with key1, and checks that decryption fails with key2.
void VerifyEncryptDecryptRoundTrip(
    OBJECT& key1, OBJECT& key2, TPMI_ALG_RSA_DECRYPT schemeAlg)
{
    TPMT_RSA_DECRYPT scheme =
        (schemeAlg == TPM_ALG_OAEP)
            ? TPMT_RSA_DECRYPT{
                  .scheme  = schemeAlg,
                  .details = {.oaep = {.hashAlg = TPM_ALG_SHA256}},
              }
            : TPMT_RSA_DECRYPT{
                  .scheme  = schemeAlg,
                  .details = {},
              };

    // Encrypt a simple message.
    TPM2B_MAX_BUFFER label = {};
    TPM2B_MAX_BUFFER plainText =
        TPM2BFromBytes<TPM2B_MAX_BUFFER>(BytesFromHexString("000102030405060708090a0b"
                                                            "0c0d0e0f1011121314151617"
                                                            "18191a1b1c1d1e1f"));
    TPM2B_PUBLIC_KEY_RSA cipherText = {};
    ASSERT_EQ(CryptoRsa_Encrypt(
                  &cipherText, &plainText.b, &key1, &scheme, &label.b, nullptr),
              TPM_RC_SUCCESS);

    // CryptoRsa_Decrypt may modify cIn in place, so make a copy.
    TPM2B_PUBLIC_KEY_RSA cipherCopyHappy = cipherText;
    TPM2B_MAX_BUFFER     decrypted;
    decrypted.t.size = sizeof(decrypted.t.buffer);
    EXPECT_TPM_RC_SUCCESS(CryptoRsa_Decrypt(
        &decrypted.b, &cipherCopyHappy.b, &key1, &scheme, &label.b));
    EXPECT_EQ(BytesFromTPM2B(decrypted.b), BytesFromTPM2B(plainText.b));

    TPM2B_PUBLIC_KEY_RSA cipherCopyWrongKey = cipherText;
    TPM2B_MAX_BUFFER     decryptedWrongKey;
    decryptedWrongKey.t.size = sizeof(decryptedWrongKey.t.buffer);
    TPM_RC rc                = CryptoRsa_Decrypt(
        &decryptedWrongKey.b, &cipherCopyWrongKey.b, &key2, &scheme, &label.b);
    EXPECT_TRUE(rc == TPM_RC_VALUE || rc == TPM_RC_SIZE)
        << "Unexpected return code: 0x" << std::hex << rc;
}

// Enumerate all supported RSA key sizes for parameterizing the test.
std::vector<uint16_t> SupportedRsaKeySizes()
{
    std::vector<uint16_t> sizes;
    for(uint16_t bits : {RSA_KEY_SIZES_BITS})
    {
        if(bits != 0)
        {
            sizes.push_back(bits);
        }
    }
    return sizes;
}

TEST_P(TestTpmRsa, KeyGenSignAndEncrypt)
{
    // This uses the default DRBG and thus requires it to be instantiated.
    CryptoRand_LibStartup();

    const uint16_t keyBits = GetParam();
    OBJECT         key1    = GenerateRsaKey(keyBits);
    OBJECT         key2    = GenerateRsaKey(keyBits);

    EXPECT_NE(BytesFromTPM2B(key1.publicArea.unique.rsa.b),
              BytesFromTPM2B(key2.publicArea.unique.rsa.b));

#  if ALG_RSAPSS
    VerifySignRoundTrip(key1, key2, TPM_ALG_RSAPSS);
#  endif  // ALG_RSAPSS

#  if ALG_RSASSA
    VerifySignRoundTrip(key1, key2, TPM_ALG_RSASSA);
#  endif  // ALG_RSASSA

#  if ALG_OAEP
    VerifyEncryptDecryptRoundTrip(key1, key2, TPM_ALG_OAEP);
#  endif  // ALG_OAEP

#  if ALG_RSAES
    VerifyEncryptDecryptRoundTrip(key1, key2, TPM_ALG_RSAES);
#  endif  // ALG_RSAES
}

INSTANTIATE_TEST_SUITE_P(
    /* no prefix */,
    TestTpmRsa,
    ::testing::ValuesIn(SupportedRsaKeySizes()),
    [](const ::testing::TestParamInfo<uint16_t>& info)
    { return "RSA" + std::to_string(info.param); });

}  // namespace

#endif  // ALG_RSA
