#include <gtest/gtest.h>

TEST(TestHello, TestPass)
{
    EXPECT_EQ(1, 1);
}

TEST(TestHello, DISABLED_TestFail)
{
    EXPECT_EQ(1, 2);
}
