#ifndef SNIFFER_CONFIG_H
#define SNIFFER_CONFIG_H

#include "sniffer/logger.h"

#include <string>

enum class CaptureBackend { cooked, raw, hex_stdin, pcap };

bool parse_log_level(const std::string& value, LogLevel& level);

struct CaptureConfig {
    CaptureBackend backend = CaptureBackend::cooked;
    std::string interface;
    std::string pcap_file;
    bool stats = false;
    bool metrics_only = false;
    bool packet_lines = false;
    bool top_traffic = false;
    unsigned queue_capacity = 0;  // Zero means use the capture default.
    unsigned cpus = 0;  // Zero means use the legacy threaded setting.
    bool threaded = false;
    LogLevel log_level = LogLevel::error;
};

// Read and validate a key-value config file, including backend-specific settings.
// If provided, configure the logger after the file has been validated.
CaptureConfig load_config(const std::string& path, Logger* logger = nullptr);

#endif
