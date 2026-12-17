#include <vector>
#include <span>
#include <string>
#include <string_view>
#include <charconv>
#include <sstream>
#include <iomanip>
#include <assert.h>
#include "tpm_tests_util.h"

// Converts a std::vector of bytes into a printable hex string.
std::string HexStringFromBytes(std::span<const unsigned char> bytes)
{
    std::stringstream ss;
    ss << std::hex << std::setfill('0') << std::uppercase;
    for(unsigned char b : bytes)
    {
        ss << std::setw(2) << static_cast<unsigned int>(b);
    }
    return ss.str();
}

// Converts a hex string to a vector of bytes. Asserts on error.
std::vector<unsigned char> BytesFromHexString(std::string_view hex)
{
    assert(hex.size() % 2 == 0);
    std::vector<unsigned char> result;
    for(auto it = hex.begin(); it < hex.end(); it += 2)
    {
        unsigned char this_byte;
        auto [_, ec] = std::from_chars(&(*it), &(*it) + 2, this_byte, 16);
        assert(ec == std::errc());
        result.push_back(this_byte);
    }

    return result;
}

// Converts a base64-encoded string into a vector of bytes.
std::vector<unsigned char> Base64Decode(std::string_view input)
{
    static const int kBase64Table[256] = {
        -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
        -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
        -1, -1, -1, -1, -1, 62, -1, -1, -1, 63, 52, 53, 54, 55, 56, 57, 58, 59, 60,
        61, -1, -1, -1, -1, -1, -1, -1, 0,  1,  2,  3,  4,  5,  6,  7,  8,  9,  10,
        11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, -1, -1, -1, -1,
        -1, -1, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42,
        43, 44, 45, 46, 47, 48, 49, 50, 51, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
        -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
        -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
        -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
        -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
        -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
        -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
        -1, -1, -1, -1, -1, -1, -1, -1, -1,
    };
    std::vector<unsigned char> out;
    uint32_t                   val  = 0;
    int                        valb = -8;
    for(unsigned char c : input)
    {
        if(c == '=')
        {
            break;
        }
        if(kBase64Table[c] == -1)
        {
            continue;
        }
        val = (val << 6) + kBase64Table[c];
        valb += 6;
        if(valb >= 0)
        {
            out.push_back(static_cast<unsigned char>((val >> valb) & 0xFF));
            valb -= 8;
        }
    }
    return out;
}

// Converts a TPM2B (any kind) into a std::vector of bytes.
std::vector<unsigned char> BytesFromTPM2B(const TPM2B& data)
{
    std::vector<unsigned char> result(data.buffer, data.buffer + data.size);
    return result;
}
