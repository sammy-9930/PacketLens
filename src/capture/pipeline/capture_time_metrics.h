#ifndef SNIFFER_PIPELINE_CAPTURE_TIME_METRICS_H
#define SNIFFER_PIPELINE_CAPTURE_TIME_METRICS_H

#include "interval_counters.h"
#include "metrics_output.h"

#include <map>
#include <utility>
#include <vector>

namespace capture_pipeline {

class CaptureTimeMetrics final : public MetricsOutput {
    using Intervals = std::map<std::uint32_t, ProtocolMetrics>;

    class Worker final : public MetricsWorker {
    public:
        explicit Worker(bool track_traffic) : track_traffic_(track_traffic) {}

        bool record(bool decoded, const PacketMetadata& metadata, const Packet& packet) override {
            IntervalCounters::record(intervals_[packet.capture_second], decoded, metadata,
                                     track_traffic_);
            return true;
        }

        bool publish() override { return true; }

    private:
        friend class CaptureTimeMetrics;
        bool track_traffic_;
        Intervals intervals_;
    };

public:
    CaptureTimeMetrics(unsigned slots, const MetricsReporter& reporter, bool track_traffic)
        : slots_(slots, Worker(track_traffic)), reporter_(reporter) {}

    MetricsWorker& worker(unsigned index) override { return slots_[index]; }
    void cancel() override {}

    // Workers own their bins until join. Merge by timestamp so file order and
    // worker scheduling cannot change interval membership or report order.
    void finish(CaptureMetrics& metrics) override {
        auto& intervals = slots_.front().intervals_;
        for (std::size_t index = 1; index < slots_.size(); ++index) {
            auto& worker_intervals = slots_[index].intervals_;
            for (auto& entry : worker_intervals) {
                const auto existing = intervals.find(entry.first);
                if (existing == intervals.end()) {
                    intervals.emplace(entry.first, std::move(entry.second));
                } else {
                    IntervalCounters::add(existing->second, entry.second);
                }
            }
            worker_intervals.clear();
        }

        if (intervals.empty()) {
            reporter_(ProtocolMetrics{}, 1.0, true);
            return;
        }

        std::uint64_t next_second = intervals.begin()->first;
        const auto last_second = intervals.rbegin()->first;
        for (const auto& entry : intervals) {
            if (entry.first > next_second) {
                reporter_(ProtocolMetrics{}, entry.first - next_second, false);
            }
            const auto& interval = entry.second;
            metrics.decoded += interval.decoded;
            metrics.skipped += interval.skipped;
            metrics.decoded_ip_bytes += interval.decoded_ip_bytes;
            reporter_(interval, 1.0, entry.first == last_second);
            next_second = static_cast<std::uint64_t>(entry.first) + 1;
        }
    }

private:
    std::vector<Worker> slots_;
    const MetricsReporter& reporter_;
};

}  // namespace capture_pipeline

#endif
