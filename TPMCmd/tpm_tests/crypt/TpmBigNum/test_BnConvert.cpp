// Include most C++ headers, then include TPM reference code C headers.
// https://stackoverflow.com/questions/69644782/extern-c-before-or-after-library-header-includes
#include <gtest/gtest.h>

// Undefine the FAIL macro from googletest because it conflicts with TPM. We will restore it below.
#undef FAIL
extern "C"
{
#include "private/TpmBigNum.h"
}

// restore googletest's FAIL macro
#undef FAIL
#define FAIL() GTEST_FAIL()

TEST(TestTpmBigNum, BnFromBytes_Simple)
{
    BN_VAR(bn, LARGEST_NUMBER_BITS * 2);
    const BYTE bytes[]  = {0x01, 0x02, 0x03, 0x04};
    uint64_t   expected = 0x01020304;

    BnFromBytes(bn, bytes, sizeof(bytes));
    EXPECT_EQ(BnGetSize(bn), 1);
    EXPECT_EQ(BnGetWord(bn, 0), expected);
}
