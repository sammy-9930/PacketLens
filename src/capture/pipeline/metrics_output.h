#ifndef SNIFFER_PIPELINE_METRICS_OUTPUT_H
#define SNIFFER_PIPELINE_METRICS_OUTPUT_H

#include "sniffer/sniffer.h"

namespace capture_pipeline {

// Each worker owns its recorder. The pipeline publishes when its input queue
// empties and before the worker exits.
class MetricsWorker {
public:
    virtual ~MetricsWorker() = default;
    virtual bool record(bool decoded, const PacketMetadata& metadata, const Packet& packet) = 0;
    virtual bool publish() = 0;
};

// Reporting strategies share the same decoder lifecycle.
class MetricsOutput {
public:
    virtual ~MetricsOutput() = default;
    virtual MetricsWorker& worker(unsigned index) = 0;
    virtual void cancel() = 0;
    // Called after all decoder workers have stopped.
    virtual void finish(CaptureMetrics& metrics) = 0;
};

}  // namespace capture_pipeline

#endif
