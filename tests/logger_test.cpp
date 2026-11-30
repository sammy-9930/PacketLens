#include "sniffer/logger.h"

#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include <sstream>

TEST(Logger, WritesErrorsByDefaultAndFormatsUtcTimestamp) {
    std::ostringstream output;
    Logger logger(output);

    EXPECT_FALSE(logger.info_enabled());
    logger.info("hidden");
    EXPECT_TRUE(output.str().empty());

    logger.error("capture failed");
    EXPECT_THAT(output.str(), testing::MatchesRegex(
        "[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z \\[error\\] cpp-sniffer: capture failed\n"));
}

TEST(Logger, EnablesInfoAndCanReturnToErrorOnly) {
    std::ostringstream output;
    Logger logger(output);

    logger.set_level(LogLevel::info);
    EXPECT_TRUE(logger.info_enabled());
    logger.info("capture started");
    logger.error("capture failed");
    logger.set_level(LogLevel::error);
    EXPECT_FALSE(logger.info_enabled());
    logger.info("hidden");

    EXPECT_THAT(output.str(), testing::HasSubstr("[info] cpp-sniffer: capture started\n"));
    EXPECT_THAT(output.str(), testing::HasSubstr("[error] cpp-sniffer: capture failed\n"));
    EXPECT_THAT(output.str(), testing::Not(testing::HasSubstr("hidden")));
}

TEST(Logger, EscapesControlCharactersAndTreatsBracesAsText) {
    std::ostringstream output;
    Logger logger(output);
    logger.set_level(LogLevel::info);

    logger.info("path {capture}\nnext\rline\tvalue\x1b[0m\x7f");

    EXPECT_THAT(output.str(), testing::HasSubstr(
        "[info] cpp-sniffer: path {capture}\\nnext\\rline\\tvalue?[0m?\n"));
}

TEST(Logger, FiltersWarningsAndDebugMessagesBySeverity) {
    std::ostringstream output;
    Logger logger(output);

    logger.warn("hidden warning");
    logger.debug("hidden debug");
    EXPECT_TRUE(output.str().empty());

    logger.set_level(LogLevel::warn);
    EXPECT_FALSE(logger.info_enabled());
    EXPECT_FALSE(logger.debug_enabled());
    logger.warn("visible warning");
    logger.debug("hidden debug");

    logger.set_level(LogLevel::debug);
    EXPECT_TRUE(logger.debug_enabled());
    EXPECT_TRUE(logger.info_enabled());
    logger.debug("visible debug");

    EXPECT_THAT(output.str(), testing::HasSubstr("[warning] cpp-sniffer: visible warning"));
    EXPECT_THAT(output.str(), testing::HasSubstr("[debug] cpp-sniffer: visible debug"));
    EXPECT_THAT(output.str(), testing::Not(testing::HasSubstr("hidden")));
}
