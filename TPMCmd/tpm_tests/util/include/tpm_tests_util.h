extern "C"
{
#include <TpmConfiguration/TpmBuildSwitches.h>
#include <tpm_public/TPMB.h>
#include <tpm_public/tpm_public.h>
#include <private/prototypes/Marshal_fp.h>
}  // extern "C"

// undefine TPM's FAIL macro since it conflicts with googletest
#undef FAIL

#include <cstdint>
#include <vector>
#include <string>
#include <string_view>
#include <gtest/gtest.h>

// Converts a std::vector of bytes into a printable hex string.
std::string HexStringFromBytes(std::span<const unsigned char> bytes);

// Converts a hex string to a vector of bytes. Asserts on error.
std::vector<unsigned char> BytesFromHexString(std::string_view hex);

// Converts a base64-encoded string into a vector of bytes.
std::vector<unsigned char> Base64Decode(std::string_view input);

// Converts a std::vector of bytes into a TPM2B of the specified type.
// T must be some typical TPM2B type.
// We inline this function in this header since the compiler does not know at
// compile-time for this library what instantiations will be needed.
// https://stackoverflow.com/questions/1639797/template-issue-causes-linker-error-c
template <typename T> inline T TPM2BFromBytes(std::span<const unsigned char> data)
{
    T result;
    assert(sizeof(result.t) >= data.size() + 2);
    result.b.size = (uint16_t)data.size();
    memcpy(result.b.buffer, data.data(), result.b.size);
    return result;
}

// Converts a TPM2B (any kind) into a std::vector of bytes.
std::vector<unsigned char> BytesFromTPM2B(const TPM2B& data);

// Checks that a function that returned a TPM_RC returned TPM_RC_SUCCESS.
#define EXPECT_TPM_RC_SUCCESS(val) EXPECT_EQ((val), TPM_RC_SUCCESS);

// Asserts that a function that returned a TPM_RC returned TPM_RC_SUCCESS.
#define ASSERT_TPM_RC_SUCCESS(val) assert((val) == TPM_RC_SUCCESS);

// Overloads to normalize the TPM unmarshal signatures
inline TPM_RC Unmarshal(TPMT_PUBLIC* target, BYTE** buffer, INT32* size)
{
    return TPMT_PUBLIC_Unmarshal(target, buffer, size, FALSE);
}
inline TPM_RC Unmarshal(TPMT_SENSITIVE* target, BYTE** buffer, INT32* size)
{
    return TPMT_SENSITIVE_Unmarshal(target, buffer, size);
}

// Generic template implementation
template <typename T> T FromBytes(const std::vector<unsigned char>& data)
{
    T     result{};
    BYTE* buffer = const_cast<BYTE*>(data.data());
    INT32 size   = static_cast<INT32>(data.size());

    ASSERT_TPM_RC_SUCCESS(Unmarshal(&result, &buffer, &size));
    assert(size == 0);

    return result;
}
