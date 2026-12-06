#include "sniffer/capture/common/ethernet_frame.h"
#include "sniffer/capture/hex_replay/hex_packet_source.h"
#include "sniffer/capture/linux_socket/linux_packet_source.h"
#include "sniffer/capture/pcap_replay/pcap_packet_source.h"
#include "sniffer/config.h"
#include "sniffer/logger.h"

#include <gtest/gtest.h>
#include <gmock/gmock.h>
#include <unistd.h>

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <sstream>
#include <stdexcept>

TEST(HexPacketSource, ReadsMixedCaseAndFinalRecordWithoutNewline) {
    std::istringstream input("\n4aBc\r\n60");
    HexPacketSource source(input);
    Packet packet{};

    EXPECT_FALSE(source.has_capture_timestamps());
    ASSERT_TRUE(source.next(packet));
    EXPECT_EQ(0x0800, packet.ether_type);
    EXPECT_EQ((std::vector<std::uint8_t>{0x4a, 0xbc}), packet.bytes);
    ASSERT_TRUE(source.next(packet));
    EXPECT_EQ(0x86dd, packet.ether_type);
    EXPECT_FALSE(source.next(packet));
}

TEST(HexPacketSource, RejectsInvalidAndOversizedRecords) {
    for (const auto& record : {std::string("4x"), std::string("x4"), std::string("4"),
                               std::string("50"), std::string(2 * 65575 + 2, '4')}) {
        std::istringstream input(record);
        HexPacketSource source(input);
        Packet packet{};
        EXPECT_THROW(source.next(packet), std::runtime_error);
    }
}

TEST(EthernetFrame, StripsStackedVlanTagsAndRejectsTruncatedHeaders) {
    const std::uint8_t frame[] = {
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0x88, 0xa8, 0, 1, 0x81, 0, 0, 2, 0x86, 0xdd, 0x60
    };
    Packet packet{};

    EXPECT_FALSE(decode_ethernet_frame(frame, 13, packet));
    EXPECT_FALSE(decode_ethernet_frame(frame, 20, packet));
    const std::uint8_t length_frame[14] = {};
    EXPECT_FALSE(decode_ethernet_frame(length_frame, sizeof(length_frame), packet));
    ASSERT_TRUE(decode_ethernet_frame(frame, sizeof(frame), packet));
    EXPECT_EQ(0x86dd, packet.ether_type);
    EXPECT_EQ((std::vector<std::uint8_t>{0x60}), packet.bytes);
}

namespace {

class TemporaryInput {
public:
    TemporaryInput() {
        char path[] = "/tmp/packetlens-test-XXXXXX";
        const int fd = mkstemp(path);
        if (fd < 0) throw std::runtime_error("could not create fixture");
        close(fd);
        path_ = path;
    }

    ~TemporaryInput() { std::remove(path_.c_str()); }

    const std::string& write(const std::string& contents) const {
        std::ofstream stream(path_, std::ios::binary);
        stream.exceptions(std::ios::failbit | std::ios::badbit);
        stream << contents;
        stream.close();
        return path_;
    }

private:
    std::string path_;
};

std::string pcap_header() {
    const char bytes[] = {
        '\xa1', '\xb2', '\xc3', '\xd4', 0, 2, 0, 4,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 64, 0, 0, 0, 1
    };
    return {bytes, sizeof(bytes)};
}

std::string pcap_record(char captured, char original) {
    const char bytes[] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, captured, 0, 0, 0, original};
    return {bytes, sizeof(bytes)};
}

}  // namespace

TEST(PcapPacketSource, ReadsBigEndianAndReportsMalformedEthernetAndEof) {
    TemporaryInput fixture;
    std::ostringstream log;
    Logger logger(log);
    logger.set_level(LogLevel::debug);
    PcapPacketSource source(fixture.write(pcap_header() + pcap_record(1, 1) + "a"), &logger);

    Packet packet{0x0800, {0x45}};
    ASSERT_TRUE(source.next(packet));
    EXPECT_EQ(0, packet.ether_type);
    EXPECT_TRUE(packet.bytes.empty());
    EXPECT_FALSE(source.next(packet));
    EXPECT_THAT(log.str(), testing::HasSubstr("PCAP header accepted (big endian)"));
    EXPECT_THAT(log.str(), testing::HasSubstr("Ethernet header is truncated"));
    EXPECT_THAT(log.str(), testing::HasSubstr("PCAP replay reached end of input"));
}

TEST(PcapPacketSource, ReadsCaptureSecondsAndValidatesFractionsInAllPcapFormats) {
    constexpr std::uint32_t capture_second = 0x01234567;
    TemporaryInput fixture;
    for (bool nanoseconds : {false, true}) {
        for (bool little_endian : {false, true}) {
            SCOPED_TRACE(testing::Message() << "nanoseconds=" << nanoseconds
                                            << ", little_endian=" << little_endian);
            auto header = pcap_header();
            if (nanoseconds) {
                header[2] = '\x3c';
                header[3] = '\x4d';
            }
            if (little_endian) {
                std::reverse(header.begin(), header.begin() + 4);
                std::swap(header[4], header[5]);
                std::swap(header[6], header[7]);
                std::reverse(header.begin() + 16, header.begin() + 20);
                std::reverse(header.begin() + 20, header.end());
            }

            const auto make_record = [&](std::uint32_t fraction) {
                auto record = pcap_record(0, 0);
                for (unsigned byte = 0; byte < 4; ++byte) {
                    const unsigned index = little_endian ? byte : 3 - byte;
                    record[index] = static_cast<char>((capture_second >> (8 * byte)) & 0xff);
                    record[4 + index] = static_cast<char>((fraction >> (8 * byte)) & 0xff);
                }
                return record;
            };
            const std::uint32_t limit = nanoseconds ? 1000000000 : 1000000;
            PcapPacketSource source(fixture.write(header + make_record(limit - 1) + make_record(limit)));
            const PacketSource& backend = source;
            EXPECT_TRUE(backend.has_capture_timestamps());
            Packet packet{};
            ASSERT_TRUE(source.next(packet));
            EXPECT_EQ(capture_second, packet.capture_second);
            EXPECT_EQ(0, packet.ether_type);
            EXPECT_THROW(source.next(packet), std::runtime_error);
        }
    }
}

TEST(PcapPacketSource, RejectsMalformedHeadersAndRecords) {
    TemporaryInput fixture;
    auto wrong_magic = pcap_header();
    wrong_magic[0] = 0;
    auto wrong_link_type = pcap_header();
    wrong_link_type.back() = 0;
    for (const auto& header : {std::string("short"), wrong_magic, wrong_link_type}) {
        EXPECT_THROW(PcapPacketSource(fixture.write(header)), std::runtime_error);
    }
    for (const auto& record : {std::string("short"), pcap_record(65, 65),
                               pcap_record(2, 1), pcap_record(2, 2) + "a"}) {
        PcapPacketSource source(fixture.write(pcap_header() + record));
        Packet packet{};
        EXPECT_THROW(source.next(packet), std::runtime_error);
    }
}

TEST(HexPacketSource, LogsBlankLinesAndEofAtDebugLevel) {
    std::istringstream input("\n45\n");
    std::ostringstream log;
    Logger logger(log);
    logger.set_level(LogLevel::debug);
    HexPacketSource source(input, &logger);
    Packet packet{};
    ASSERT_TRUE(source.next(packet));
    EXPECT_FALSE(source.next(packet));
    EXPECT_THAT(log.str(), testing::HasSubstr("hex replay skipped a blank line"));
    EXPECT_THAT(log.str(), testing::HasSubstr("hex replay reached end of input"));
}

TEST(LinuxPacketSource, LogsInterfaceLookupAndRejectsAnEmptyInterface) {
    std::ostringstream log;
    Logger logger(log);
    logger.set_level(LogLevel::debug);

    EXPECT_THROW(LinuxPacketSource("", LinuxPacketSource::Mode::cooked, &logger), std::system_error);
    EXPECT_THAT(log.str(), testing::HasSubstr("resolving Linux capture interface"));
}

TEST(CaptureConfig, ConfiguresLoggerAfterSuccessfulValidation) {
    TemporaryInput fixture;
    std::ostringstream log;
    Logger logger(log);

    const auto debug = load_config(fixture.write(
        "# replay\nbackend = hex-stdin\ncpus = auto\nlog_level = debug\n"), &logger);
    EXPECT_EQ(LogLevel::debug, debug.log_level);
    EXPECT_GT(debug.cpus, 0u);
    EXPECT_TRUE(logger.debug_enabled());
    EXPECT_THAT(log.str(), testing::HasSubstr("configuration loaded"));

    EXPECT_THROW(load_config(fixture.write("log_level=warn\nbackend=raw\n"), &logger),
                 std::runtime_error);
    EXPECT_TRUE(logger.debug_enabled());
    const auto warn = load_config(fixture.write("log_level=warn\nbackend=raw\ninterface=lo\n"), &logger);
    EXPECT_EQ(LogLevel::warn, warn.log_level);
    EXPECT_FALSE(logger.info_enabled());
}

TEST(CaptureConfig, RejectsMalformedOrInconsistentSettings) {
    TemporaryInput fixture;
    for (const auto* contents : {"bad line", "backend=raw\nbackend=cooked",
                                 "backend=other", "interface=", "pcap_file=",
                                 "backend=pcap", "pcap_file=input.pcap", "backend=hex-stdin\ninterface=lo",
                                 "cpus=99999999999999999", "stats=maybe", "unknown=value"}) {
        SCOPED_TRACE(contents);
        EXPECT_THROW(load_config(fixture.write(contents)), std::runtime_error);
    }
}

TEST(CaptureConfig, ReadsExplicitCookedAndBooleanSettings) {
    TemporaryInput fixture;
    const auto config = load_config(fixture.write(
        "backend=cooked\ninterface=lo\npacket_lines=true\n"
        "threaded=false\nqueue_capacity=8\nlog_level=error\n"));

    EXPECT_EQ(CaptureBackend::cooked, config.backend);
    EXPECT_EQ("lo", config.interface);
    EXPECT_TRUE(config.packet_lines);
    EXPECT_FALSE(config.threaded);
    EXPECT_EQ(8u, config.queue_capacity);
    EXPECT_EQ(LogLevel::error, config.log_level);
}
