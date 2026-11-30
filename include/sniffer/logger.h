#ifndef SNIFFER_LOGGER_H
#define SNIFFER_LOGGER_H

#include <iosfwd>
#include <memory>
#include <string>

namespace spdlog {
class logger;
}

enum class LogLevel { error, warn, info, debug };

class Logger {
public:
    Logger();
    // The stream must outlive the logger.
    explicit Logger(std::ostream& output);
    ~Logger();

    void set_level(LogLevel level);
    bool debug_enabled() const;
    bool info_enabled() const;
    void debug(const char* message);
    void warn(const char* message);
    void info(const std::string& message);
    void error(const std::string& message);

private:
    explicit Logger(std::unique_ptr<spdlog::logger> logger);

    std::unique_ptr<spdlog::logger> logger_;
};

#endif
