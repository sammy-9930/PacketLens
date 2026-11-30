#include "sniffer/logger.h"

#include <spdlog/logger.h>
#include <spdlog/pattern_formatter.h>
#include <spdlog/sinks/ostream_sink.h>
#include <spdlog/sinks/stdout_sinks.h>

#include <utility>

namespace {

// Keep paths and other external text on a single diagnostic line.
std::string escape_message(const std::string& message) {
    std::string escaped;
    escaped.reserve(message.size());
    for (const unsigned char character : message) {
        switch (character) {
        case '\n': escaped += "\\n"; break;
        case '\r': escaped += "\\r"; break;
        case '\t': escaped += "\\t"; break;
        default: escaped += character < 32 || character == 127 ? '?' : static_cast<char>(character);
        }
    }
    return escaped;
}

}  // namespace

Logger::Logger()
    : Logger(std::make_unique<spdlog::logger>("cpp-sniffer",
                                             std::make_shared<spdlog::sinks::stderr_sink_mt>())) {}

Logger::Logger(std::ostream& output)
    : Logger(std::make_unique<spdlog::logger>("cpp-sniffer",
                                             std::make_shared<spdlog::sinks::ostream_sink_mt>(output))) {}

Logger::Logger(std::unique_ptr<spdlog::logger> logger) : logger_(std::move(logger)) {
    logger_->set_pattern("%Y-%m-%dT%H:%M:%SZ [%l] %n: %v", spdlog::pattern_time_type::utc);
    set_level(LogLevel::error);
}

Logger::~Logger() = default;

void Logger::set_level(LogLevel level) {
    switch (level) {
    case LogLevel::debug: logger_->set_level(spdlog::level::debug); break;
    case LogLevel::info: logger_->set_level(spdlog::level::info); break;
    case LogLevel::warn: logger_->set_level(spdlog::level::warn); break;
    case LogLevel::error: logger_->set_level(spdlog::level::err); break;
    }
}

bool Logger::debug_enabled() const {
    return logger_->should_log(spdlog::level::debug);
}

void Logger::debug(const char* message) {
    if (debug_enabled()) {
        logger_->debug("{}", escape_message(message));
    }
}

void Logger::warn(const char* message) {
    if (logger_->should_log(spdlog::level::warn)) {
        logger_->warn("{}", escape_message(message));
    }
}

bool Logger::info_enabled() const {
    return logger_->should_log(spdlog::level::info);
}

void Logger::info(const std::string& message) {
    if (info_enabled()) {
        logger_->info("{}", escape_message(message));
    }
}

void Logger::error(const std::string& message) {
    logger_->error("{}", escape_message(message));
}
