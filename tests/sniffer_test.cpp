#include "sniffer/sniffer.h"
#include "sniffer/logger.h"
#include "mocks/packet_pipeline.h"
#include "../src/capture/pipeline/bounded_queue.h"
#include "../src/capture/pipeline/capture_time_metrics.h"
#include "../src/capture/pipeline/timed_metrics.h"
#include "sniffer/capture/hex_replay/hex_packet_source.h"

#include <gmock/gmock.h>
#include <gtest/gtest.h>
#include <array>
#include <chrono>
#include <future>
#include <limits>
#include <sstream>
#include <stdexcept>
#include <thread>

namespace {

using testing::_;
using testing::DoAll;
using testing::Field;
using testing::HasSubstr;
using testing::InSequence;
using testing::Return;
using testing::SetArgReferee;
using testing::StrictMock;

// Build a minimal IPv4 fixture with the requested protocol number.
Packet ipv4(std::uint8_t protocol) {
    return {0x0800, {0x45, 0, 0, 20, 0, 0, 0, 0, 64, protocol,
                     0, 0, 192, 0, 2, 1, 198, 51, 100, 2}};
}

// Build a minimal IPv6 fixture with the requested next-header number.
Packet ipv6(std::uint8_t next) {
    Packet packet{0x86dd, std::vector<std::uint8_t>(40)};
    packet.bytes[0] = 0x60;
    packet.bytes[6] = next;
    packet.bytes[23] = 1;
    packet.bytes[39] = 2;
    return packet;
}

TEST(ProtocolDecoder, NamesCommonIPv4ProtocolsAndIncludesEndpoints) {
    std::ostringstream output;
    EXPECT_TRUE(print_packet(ipv4(6), output));
    EXPECT_TRUE(print_packet(ipv4(17), output));
    EXPECT_TRUE(print_packet(ipv4(1), output));
    EXPECT_EQ("IPv4 192.0.2.1 -> 198.51.100.2 protocol=TCP(6) bytes=20\n"
              "IPv4 192.0.2.1 -> 198.51.100.2 protocol=UDP(17) bytes=20\n"
              "IPv4 192.0.2.1 -> 198.51.100.2 protocol=ICMP(1) bytes=20\n",
              output.str());
}

TEST(ProtocolDecoder, ReportsAnUnmappedProtocolNumber) {
    std::ostringstream output;
    EXPECT_TRUE(print_packet(ipv4(253), output));
    EXPECT_THAT(output.str(), HasSubstr("protocol=Unknown(253)"));
}

TEST(ProtocolDecoder, FollowsIPv6ExtensionHeaders) {
    Packet packet = ipv6(0);
    packet.bytes.resize(56);
    packet.bytes[5] = 16;
    // Chain Hop-by-Hop Options to Destination Options, then ICMPv6.
    packet.bytes[40] = 60;
    packet.bytes[48] = 58;
    std::ostringstream output;
    ASSERT_TRUE(print_packet(packet, output));
    EXPECT_EQ("IPv6 ::1 -> ::2 protocol=ICMPv6(58) bytes=56\n", output.str());
}

TEST(ProtocolDecoder, RejectsMalformedPacketsAndIgnoresNonIpFrames) {
    Packet short_ipv4 = ipv4(6);
    short_ipv4.bytes.pop_back();
    Packet invalid_ihl = ipv4(6);
    invalid_ihl.bytes[0] = 0x46;
    Packet invalid_extension = ipv6(60);
    invalid_extension.bytes.resize(48);
    invalid_extension.bytes[5] = 8;
    invalid_extension.bytes[41] = 1;

    std::ostringstream output;
    EXPECT_FALSE(print_packet(short_ipv4, output));
    EXPECT_FALSE(print_packet(invalid_ihl, output));
    EXPECT_FALSE(print_packet(invalid_extension, output));
    EXPECT_FALSE(print_packet(Packet{0x0806, {}}, output));
    EXPECT_TRUE(output.str().empty());
}

TEST(CaptureLoop, SkipsNonIpPacketsAndStopsWhenSourceEnds) {
    StrictMock<MockPacketSource> source;
    const InSequence sequence;
    EXPECT_CALL(source, next(_)).WillOnce([](Packet& packet) {
        packet = Packet{0x0806, {}};
        return true;
    });
    EXPECT_CALL(source, next(_)).WillOnce([](Packet& packet) {
        packet = ipv4(17);
        return true;
    });
    EXPECT_CALL(source, next(_)).WillOnce(Return(false));

    std::ostringstream output;
    run(source, output);
    EXPECT_EQ("IPv4 192.0.2.1 -> 198.51.100.2 protocol=UDP(17) bytes=20\n",
              output.str());
}

TEST(CaptureLoop, WritesOnlyMetadataFromAcceptedPackets) {
    StrictMock<MockPacketSource> source;
    StrictMock<MockPacketDecoder> decoder;
    StrictMock<MockPacketSink> sink;
    const InSequence sequence;
    const PacketMetadata metadata{IpVersion::v4, "192.0.2.1", "198.51.100.2", 17, 20};

    EXPECT_CALL(sink, ready()).WillOnce(Return(true));
    EXPECT_CALL(source, next(_))
        .WillOnce(DoAll(SetArgReferee<0>(Packet{0x0806, {}}), Return(true)));
    // StrictMock rejects any sink write for this packet.
    EXPECT_CALL(decoder, decode(Field(&Packet::ether_type, 0x0806), _))
        .WillOnce(Return(false));

    EXPECT_CALL(sink, ready()).WillOnce(Return(true));
    EXPECT_CALL(source, next(_))
        .WillOnce(DoAll(SetArgReferee<0>(ipv4(17)), Return(true)));
    EXPECT_CALL(decoder, decode(Field(&Packet::ether_type, 0x0800), _))
        .WillOnce(DoAll(SetArgReferee<1>(metadata), Return(true)));
    EXPECT_CALL(sink, write(_)).WillOnce([&](const PacketMetadata& written) {
        EXPECT_EQ(metadata.version, written.version);
        EXPECT_EQ(metadata.source, written.source);
        EXPECT_EQ(metadata.destination, written.destination);
        EXPECT_EQ(metadata.protocol, written.protocol);
        EXPECT_EQ(metadata.length, written.length);
    });

    EXPECT_CALL(sink, ready()).WillOnce(Return(true));
    EXPECT_CALL(source, next(_)).WillOnce(Return(false));

    run(source, decoder, sink);
}

TEST(CaptureLoop, StopsReadingWhenSinkBecomesUnavailable) {
    StrictMock<MockPacketSource> source;
    StrictMock<MockPacketDecoder> decoder;
    StrictMock<MockPacketSink> sink;
    const InSequence sequence;

    EXPECT_CALL(sink, ready()).WillOnce(Return(true));
    EXPECT_CALL(source, next(_))
        .WillOnce(DoAll(SetArgReferee<0>(ipv4(17)), Return(true)));
    EXPECT_CALL(decoder, decode(_, _))
        .WillOnce(DoAll(SetArgReferee<1>(PacketMetadata{}), Return(true)));
    EXPECT_CALL(sink, write(_));
    // An extra source read after the sink becomes unavailable fails this test.
    EXPECT_CALL(sink, ready()).WillOnce(Return(false));

    run(source, decoder, sink);
}

TEST(ThreadedCapture, DrainsMoreThanOneQueueWithoutLosingResults) {
    std::string input;
    std::vector<std::string> expected;
    for (int i = 0; i < 80; ++i) {
        input += "450000140000000040060000c0000201c6336402\n";
        input += "450000140000000040110000c0000201c6336402\n";
        expected.emplace_back("IPv4 192.0.2.1 -> 198.51.100.2 protocol=TCP(6) bytes=20");
        expected.emplace_back("IPv4 192.0.2.1 -> 198.51.100.2 protocol=UDP(17) bytes=20");
    }
    std::istringstream records(input);
    HexPacketSource source(records);
    IpPacketDecoder decoder;
    std::ostringstream output;
    StreamPacketSink sink(output);

    const auto metrics = run_threaded(source, decoder, sink, 4);

    std::istringstream lines(output.str());
    std::vector<std::string> actual;
    for (std::string line; std::getline(lines, line);) {
        actual.push_back(line);
    }
    EXPECT_THAT(actual, testing::UnorderedElementsAreArray(expected));
    EXPECT_EQ(160u, metrics.packets_read);
    EXPECT_EQ(160u, metrics.decoded);
    EXPECT_EQ(3200u, metrics.decoded_ip_bytes);
    EXPECT_EQ(0u, metrics.skipped);
    EXPECT_GT(metrics.queue_high_water, 0u);
    EXPECT_LE(metrics.queue_high_water, 64u);
}

TEST(ThreadedCapture, DispatchesRoundRobinToDedicatedWorkers) {
    std::istringstream records("450000140000000040010000c0000201c6336402\n"
                               "450000140000000040020000c0000201c6336402\n"
                               "450000140000000040030000c0000201c6336402\n"
                               "450000140000000040040000c0000201c6336402\n");
    HexPacketSource source(records);
    StrictMock<MockPacketDecoder> decoder;
    const IpPacketDecoder ip_decoder;
    std::array<std::thread::id, 4> threads{};
    EXPECT_CALL(decoder, decode(_, _)).Times(4)
        .WillRepeatedly([&](const Packet& packet, PacketMetadata& metadata) {
            threads.at(packet.bytes.at(9) - 1) = std::this_thread::get_id();
            return ip_decoder.decode(packet, metadata);
        });

    EXPECT_EQ(4u, run_metrics(source, decoder, 2, [](const ProtocolMetrics&, double, bool) {}).decoded);
    EXPECT_EQ(threads[0], threads[2]);
    EXPECT_EQ(threads[1], threads[3]);
    EXPECT_NE(threads[0], threads[1]);
}

TEST(ThreadedCapture, WritesCompletedPacketWhileEarlierPacketIsStillDecoding) {
    std::istringstream records("450000140000000040060000c0000201c6336402\n"
                               "450000140000000040110000c0000201c6336402");
    HexPacketSource source(records);
    StrictMock<MockPacketDecoder> decoder;
    StrictMock<MockPacketSink> sink;
    std::promise<void> second_written;
    auto done = second_written.get_future();
    const IpPacketDecoder ip_decoder;

    EXPECT_CALL(sink, ready()).WillRepeatedly(Return(true));
    EXPECT_CALL(sink, write(Field(&PacketMetadata::protocol, 17u)))
        .WillOnce([&](const PacketMetadata&) { second_written.set_value(); });
    EXPECT_CALL(sink, write(Field(&PacketMetadata::protocol, 6u)));
    EXPECT_CALL(decoder, decode(_, _)).Times(2)
        .WillRepeatedly([&](const Packet& packet, PacketMetadata& metadata) {
            if (packet.bytes[9] == 6 &&
                done.wait_for(std::chrono::seconds(2)) != std::future_status::ready) {
                throw std::runtime_error("completed packet could not reach the sink");
            }
            return ip_decoder.decode(packet, metadata);
        });

    EXPECT_EQ(2u, run_threaded(source, decoder, sink, 2).decoded);
}

TEST(ThreadedCapture, PropagatesWorkerFailure) {
    std::istringstream records("450000140000000040060000c0000201c6336402");
    HexPacketSource source(records);
    StrictMock<MockPacketDecoder> decoder;
    std::ostringstream output;
    StreamPacketSink sink(output);
    EXPECT_CALL(decoder, decode(_, _)).WillOnce([](const Packet&, PacketMetadata&) -> bool {
        throw std::runtime_error("decoder error");
    });

    EXPECT_THROW(run_threaded(source, decoder, sink, 4), std::runtime_error);
}

TEST(ThreadedCapture, PropagatesWriterFailureAndReleasesWorkers) {
    std::string input;
    for (int i = 0; i < 2048; ++i) {
        input += "450000140000000040110000c0000201c6336402\n";
    }
    std::istringstream records(input);
    HexPacketSource source(records);
    IpPacketDecoder decoder;
    StrictMock<MockPacketSink> sink;
    EXPECT_CALL(sink, ready()).WillRepeatedly(Return(true));
    EXPECT_CALL(sink, write(_)).WillOnce([](const PacketMetadata&) {
        throw std::runtime_error("writer failure");
    });

    EXPECT_THROW(run_threaded(source, decoder, sink, 4), std::runtime_error);
}

TEST(CaptureMetrics, MergesPartialBatchesAndProtocolCountsOnExit) {
    for (const unsigned workers : {0u, 3u}) {
        std::istringstream records("450000140000000040060000c0000201c6336402\n"
                                   "450000140000000040110000c0000201c6336402\n"
                                   "4500\n");
        HexPacketSource source(records);
        IpPacketDecoder decoder;
        ProtocolMetrics totals;
        unsigned finals = 0;
        const auto metrics = run_metrics(source, decoder, workers,
            [&](const ProtocolMetrics& interval, double seconds, bool final) {
                EXPECT_GT(seconds, 0);
                finals += final;
                totals.protocols[6] += interval.protocols[6];
                totals.protocols[17] += interval.protocols[17];
                totals.decoded_ip_bytes += interval.decoded_ip_bytes;
            });

        EXPECT_EQ(1u, finals);
        EXPECT_EQ(3u, metrics.packets_read);
        EXPECT_EQ(2u, metrics.decoded);
        EXPECT_EQ(1u, metrics.skipped);
        EXPECT_EQ(40u, metrics.decoded_ip_bytes);
        EXPECT_EQ(40u, totals.decoded_ip_bytes);
        EXPECT_EQ(1u, totals.protocols[6]);
        EXPECT_EQ(1u, totals.protocols[17]);
    }
}

TEST(ProtocolDecoder, LogsRejectedIpAndSkipsInvalidAuthenticationHeaders) {
    std::ostringstream log;
    Logger logger(log);
    logger.set_level(LogLevel::debug);
    IpPacketDecoder decoder(&logger);
    PacketMetadata metadata{};
    EXPECT_FALSE(decoder.decode({0x0806, {}}, metadata));
    EXPECT_THAT(log.str(), HasSubstr("IP decoder skipped a non-IP frame"));

    auto packet = ipv6(51);
    packet.bytes.resize(52);
    packet.bytes[5] = 12;
    packet.bytes[40] = 59;
    EXPECT_FALSE(decoder.decode(packet, metadata));
    EXPECT_THAT(log.str(), HasSubstr("IPv6 extension header chain is invalid"));

    packet.bytes[41] = 1;
    ASSERT_TRUE(decoder.decode(packet, metadata));
    EXPECT_EQ(59u, metadata.protocol);
    packet.bytes[41] = 2;
    EXPECT_FALSE(decoder.decode(packet, metadata));
}

TEST(CaptureLoop, LogsInlineStartupAndFormatterWriteFailure) {
    std::istringstream input("450000140000000040110000c0000201c6336402");
    HexPacketSource source(input);
    IpPacketDecoder decoder;
    std::ostringstream output;
    std::ostringstream log;
    Logger logger(log);
    logger.set_level(LogLevel::debug);
    StreamPacketSink sink(output, &logger);

    EXPECT_EQ(1u, run(source, decoder, sink, &logger).decoded);
    EXPECT_THAT(log.str(), HasSubstr("inline packet output started"));
    output.setstate(std::ios::badbit);
    sink.write(PacketMetadata{});
    EXPECT_THAT(log.str(), HasSubstr("packet formatter could not write"));
}

TEST(ThreadedCapture, LogsMissingSinkBeforeAndDuringCapture) {
    std::istringstream input("450000140000000040110000c0000201c6336402");
    HexPacketSource source(input);
    IpPacketDecoder decoder;
    std::ostringstream log;
    Logger logger(log);
    logger.set_level(LogLevel::debug);
    StrictMock<MockPacketSink> sink;
    EXPECT_CALL(sink, ready()).WillOnce(Return(false)).WillOnce(Return(true)).WillOnce(Return(false));

    EXPECT_EQ(0u, run_threaded(source, decoder, sink, 1, 64, &logger).packets_read);
    EXPECT_EQ(1u, run_threaded(source, decoder, sink, 1, 64, &logger).packets_read);
    EXPECT_THAT(log.str(), HasSubstr("threaded capture could not start"));
    EXPECT_THAT(log.str(), HasSubstr("threaded packet output started"));
    EXPECT_THAT(log.str(), HasSubstr("packet writer started"));
    EXPECT_THAT(log.str(), HasSubstr("packet writer stopped because its sink is unavailable"));
}

TEST(CaptureMetrics, LogsPipelineModeAndPropagatesReporterFailure) {
    std::ostringstream log;
    Logger logger(log);
    logger.set_level(LogLevel::debug);
    IpPacketDecoder decoder;
    for (const auto workers : {0u, 1u}) {
        std::istringstream input;
        HexPacketSource source(input);
        EXPECT_THROW(run_metrics(source, decoder, workers,
                                 [](const ProtocolMetrics&, double, bool) {
                                     throw std::runtime_error("reporter failed");
                                 }, 64, false, &logger), std::runtime_error);
    }
    EXPECT_THAT(log.str(), HasSubstr("inline metrics started"));
    EXPECT_THAT(log.str(), HasSubstr("threaded metrics started"));
}

TEST(ProtocolDecoder, ReadsPortsOnlyFromTheFirstIpv6Fragment) {
    auto packet = ipv6(44);
    packet.bytes.resize(56);
    packet.bytes[5] = 16;
    packet.bytes[40] = 17;
    packet.bytes[43] = 1;  // More fragments, zero offset.
    packet.bytes[48] = 0x04;
    packet.bytes[49] = 0xd2;
    packet.bytes[51] = 53;

    PacketMetadata metadata{};
    ASSERT_TRUE(decode_packet(packet, metadata));
    EXPECT_TRUE(metadata.has_ports);
    EXPECT_EQ(1234u, metadata.source_port);
    EXPECT_EQ(53u, metadata.destination_port);

    packet.bytes[43] = 8;  // Nonzero fragment offset.
    ASSERT_TRUE(decode_packet(packet, metadata));
    EXPECT_EQ(17u, metadata.protocol);
    EXPECT_FALSE(metadata.has_ports);
}

TEST(ProtocolDecoder, RejectsTruncatedIpv6HeadersPayloadsAndExtensions) {
    PacketMetadata metadata{};
    auto packet = ipv6(60);
    packet.bytes[5] = 8;
    EXPECT_FALSE(decode_packet(packet, metadata));

    packet.bytes[5] = 4;
    packet.bytes.resize(44);
    EXPECT_FALSE(decode_packet(packet, metadata));

    packet.bytes.resize(39);
    EXPECT_FALSE(decode_packet(packet, metadata));
    packet.bytes.resize(40);
    packet.bytes[0] = 0x40;
    EXPECT_FALSE(decode_packet(packet, metadata));
}

TEST(BoundedQueue, RejectsZeroCapacityAndLetsAnIdleConsumerStop) {
    using capture_pipeline::BoundedQueue;
    EXPECT_THROW(BoundedQueue<int>(0), std::invalid_argument);

    BoundedQueue<int> queue(1);
    int value = 0;
    EXPECT_FALSE(queue.pop(value, [] { return false; }));
    EXPECT_TRUE(queue.push(42));
    queue.close();
    EXPECT_FALSE(queue.push(43));
    ASSERT_TRUE(queue.pop(value, [] { return false; }));
    EXPECT_EQ(42, value);
    EXPECT_FALSE(queue.pop(value, [] { return false; }));
}

TEST(ThreadedCapture, DrainsQueuedPacketsBeforeRethrowingInputFailure) {
    StrictMock<MockPacketSource> source;
    IpPacketDecoder decoder;
    std::ostringstream output;
    StreamPacketSink sink(output);
    EXPECT_CALL(source, next(_))
        .WillOnce(DoAll(SetArgReferee<0>(ipv4(17)), Return(true)))
        .WillOnce([](Packet&) -> bool { throw std::runtime_error("input failed"); });

    EXPECT_THROW(run_threaded(source, decoder, sink, 0), std::invalid_argument);
    EXPECT_THROW(run_threaded(source, decoder, sink, 1), std::runtime_error);
    EXPECT_THAT(output.str(), HasSubstr("protocol=UDP(17)"));
}

TEST(CaptureMetrics, ReportsBeforeInputEndsAndMarksFinalInterval) {
    StrictMock<MockPacketSource> source;
    IpPacketDecoder decoder;
    std::promise<void> reported;
    auto first_report = reported.get_future();
    unsigned live_intervals = 0;
    unsigned final_intervals = 0;
    EXPECT_CALL(source, next(_))
        .WillOnce(DoAll(SetArgReferee<0>(ipv4(17)), Return(true)))
        .WillOnce([&](Packet&) {
            EXPECT_EQ(std::future_status::ready, first_report.wait_for(std::chrono::seconds(5)));
            return false;
        });
    const auto metrics = run_metrics(source, decoder, 0,
        [&](const ProtocolMetrics& interval, double, bool final) {
            final_intervals += final;
            if (!final) {
                ++live_intervals;
                if (interval.decoded > 0) {
                    EXPECT_EQ(1u, interval.decoded);
                    reported.set_value();
                }
            }
        });
    EXPECT_EQ(1u, metrics.decoded);
    EXPECT_GE(live_intervals, 1u);
    EXPECT_EQ(1u, final_intervals);
}

TEST(CaptureMetrics, PublishesAFullBatchAndClearsDrainedCounters) {
    capture_pipeline::WorkerMetrics worker;
    const PacketMetadata packet{IpVersion::v4, "192.0.2.1", "198.51.100.2", 17, 20};
    for (unsigned i = 0; i < 63; ++i) {
        EXPECT_TRUE(worker.record(true, packet, Packet{}));
    }
    ProtocolMetrics interval;
    worker.drain(interval);
    EXPECT_EQ(0u, interval.decoded);

    EXPECT_TRUE(worker.record(false, packet, Packet{}));
    worker.drain(interval);
    EXPECT_EQ(63u, interval.decoded);
    EXPECT_EQ(63u, interval.protocols[17]);
    EXPECT_EQ(1u, interval.skipped);
    EXPECT_EQ(1260u, interval.decoded_ip_bytes);

    ProtocolMetrics next_interval;
    worker.drain(next_interval);
    EXPECT_EQ(0u, next_interval.decoded);
    EXPECT_EQ(0u, next_interval.skipped);
}

TEST(CaptureTimeMetrics, MergesWorkerCountersInTimestampOrderWithSparseGaps) {
    struct Report {
        ProtocolMetrics metrics;
        double duration;
        bool final;
    };
    std::vector<Report> reports;
    const MetricsReporter reporter = [&](const ProtocolMetrics& metrics, double duration, bool final) {
        reports.push_back({metrics, duration, final});
    };
    capture_pipeline::CaptureTimeMetrics capture_time(2, reporter, true);
    capture_pipeline::MetricsOutput& output = capture_time;
    auto& first_worker = output.worker(0);
    auto& second_worker = output.worker(1);
    const PacketMetadata udp{IpVersion::v4, "192.0.2.1", "198.51.100.2", 17, 20};
    constexpr auto last_second = std::numeric_limits<std::uint32_t>::max();

    ASSERT_TRUE(first_worker.record(false, udp, Packet{0, {}, last_second}));
    ASSERT_TRUE(second_worker.record(true, udp, Packet{0, {}, 0}));
    ASSERT_TRUE(first_worker.record(true, udp, Packet{0, {}, 0}));
    ASSERT_TRUE(first_worker.publish());
    ASSERT_TRUE(second_worker.publish());
    EXPECT_TRUE(reports.empty());

    CaptureMetrics totals;
    output.finish(totals);

    ASSERT_EQ(3u, reports.size());
    EXPECT_DOUBLE_EQ(1.0, reports[0].duration);
    EXPECT_EQ(2u, reports[0].metrics.protocols[17]);
    EXPECT_EQ(40u, reports[0].metrics.decoded_ip_bytes);
    EXPECT_EQ(2u, reports[0].metrics.sources.at(udp.source).packets);
    EXPECT_FALSE(reports[0].final);
    EXPECT_DOUBLE_EQ(last_second - 1.0, reports[1].duration);
    EXPECT_EQ(0u, reports[1].metrics.decoded);
    EXPECT_EQ(0u, reports[1].metrics.skipped);
    EXPECT_FALSE(reports[1].final);
    EXPECT_DOUBLE_EQ(1.0, reports[2].duration);
    EXPECT_EQ(1u, reports[2].metrics.skipped);
    EXPECT_TRUE(reports[2].final);
    EXPECT_EQ(2u, totals.decoded);
    EXPECT_EQ(1u, totals.skipped);
    EXPECT_EQ(40u, totals.decoded_ip_bytes);
}

TEST(CaptureTimeMetrics, EmitsOneEmptyFinalIntervalForAnEmptyCapture) {
    unsigned calls = 0;
    const MetricsReporter reporter = [&](const ProtocolMetrics& interval, double duration, bool final) {
        ++calls;
        EXPECT_TRUE(final);
        EXPECT_GT(duration, 0.0);
        EXPECT_EQ(0u, interval.decoded);
        EXPECT_EQ(0u, interval.skipped);
        EXPECT_EQ(0u, interval.decoded_ip_bytes);
    };
    capture_pipeline::CaptureTimeMetrics output(1, reporter, false);
    CaptureMetrics totals;
    output.finish(totals);
    EXPECT_EQ(1u, calls);
    EXPECT_EQ(0u, totals.decoded);
    EXPECT_EQ(0u, totals.skipped);
}

}  // namespace
