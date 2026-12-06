#ifndef SNIFFER_PIPELINE_INTERVAL_COUNTERS_H
#define SNIFFER_PIPELINE_INTERVAL_COUNTERS_H

#include "sniffer/sniffer.h"

namespace capture_pipeline {

struct IntervalCounters {
    static void record(ProtocolMetrics& interval, bool decoded,
                       const PacketMetadata& metadata, bool track_traffic) {
        if (!decoded) {
            ++interval.skipped;
            return;
        }
        ++interval.decoded;
        interval.decoded_ip_bytes += metadata.length;
        ++interval.protocols.at(metadata.protocol);
        if (track_traffic) {
            record_traffic(interval, metadata);
        }
    }

    // Add packet, byte, and protocol counts from one snapshot into another.
    static void add(ProtocolMetrics& target, const ProtocolMetrics& delta) {
        target.decoded += delta.decoded;
        target.skipped += delta.skipped;
        target.decoded_ip_bytes += delta.decoded_ip_bytes;
        for (std::size_t i = 0; i < target.protocols.size(); ++i) {
            target.protocols[i] += delta.protocols[i];
        }
        merge_counts(target.sources, delta.sources);
        merge_counts(target.destinations, delta.destinations);
        merge_counts(target.flows, delta.flows);
    }

private:
    static void record_traffic(ProtocolMetrics& interval, const PacketMetadata& packet) {
        const auto count = [&](TrafficCount& entry) {
            ++entry.packets;
            entry.bytes += packet.length;
        };
        count(interval.sources[packet.source]);
        count(interval.destinations[packet.destination]);

        const auto endpoint = [&](const std::string& address, unsigned port) {
            if (!packet.has_ports) {
                return address;
            }
            const auto suffix = ":" + std::to_string(port);
            return packet.version == IpVersion::v6 ? "[" + address + "]" + suffix
                                                  : address + suffix;
        };
        const auto flow = std::string(protocol_name(packet.protocol)) + "(" + std::to_string(packet.protocol)
            + ") " + endpoint(packet.source, packet.source_port) + " -> "
            + endpoint(packet.destination, packet.destination_port);
        count(interval.flows[flow]);
    }

    static void merge_counts(TrafficCounts& target, const TrafficCounts& delta) {
        for (const auto& item : delta) {
            auto& count = target[item.first];
            count.packets += item.second.packets;
            count.bytes += item.second.bytes;
        }
    }
};

}  // namespace capture_pipeline

#endif
