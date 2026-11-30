CXX ?= g++
PKG_CONFIG ?= pkg-config
SPDLOG_CFLAGS ?= $(shell $(PKG_CONFIG) --cflags spdlog)
SPDLOG_LIBS ?= $(shell $(PKG_CONFIG) --libs spdlog)
CXXFLAGS ?= -O2 -Wall -Wextra -Wpedantic
TEST_STD ?= c++14
BENCHMARK_LIBS ?= -lbenchmark
GTEST_LIBS ?= -lgmock_main -lgmock -lgtest

GCOVR ?= gcovr
OBJECT_DIR ?= build
BIN_PREFIX ?=
COVERAGE_DIR := build/coverage

LOGGER_OBJECT := $(OBJECT_DIR)/src/logging/logger.o
CORE_OBJECTS := $(OBJECT_DIR)/src/capture/capture_loop.o \
                $(OBJECT_DIR)/src/capture/threaded_capture.o \
                $(OBJECT_DIR)/src/capture/pipeline/packet_output.o \
                $(OBJECT_DIR)/src/capture/common/ethernet_frame.o \
                $(OBJECT_DIR)/src/decode/ip_decoder.o \
                $(OBJECT_DIR)/src/output/packet_formatter.o \
                $(LOGGER_OBJECT)
LINUX_SOCKET_OBJECTS := $(OBJECT_DIR)/src/capture/linux_socket/linux_packet_source.o
HEX_REPLAY_OBJECTS := $(OBJECT_DIR)/src/capture/hex_replay/hex_packet_source.o
PCAP_REPLAY_OBJECTS := $(OBJECT_DIR)/src/capture/pcap_replay/pcap_packet_source.o
CLI_OBJECTS := $(OBJECT_DIR)/src/main.o $(OBJECT_DIR)/src/config/config.o $(LINUX_SOCKET_OBJECTS) $(HEX_REPLAY_OBJECTS) $(PCAP_REPLAY_OBJECTS)
TEST_OBJECTS := $(OBJECT_DIR)/tests/sniffer_test.o $(OBJECT_DIR)/tests/packet_sources_test.o $(OBJECT_DIR)/tests/logger_test.o

LINUX_TEST_OBJECT := $(OBJECT_DIR)/tests/linux_packet_source_test.o
comma := ,
LINUX_TEST_WRAPS := $(addprefix -Wl$(comma)--wrap=,if_nametoindex socket bind poll recvfrom getsockopt close)

BENCHMARK_OBJECTS := $(OBJECT_DIR)/benchmarks/capture_benchmark.o
PACKAGE := build/packetlens-linux-$(shell uname -m).tar.gz

.PHONY: all test benchmark package coverage clean
all: $(BIN_PREFIX)cpp-sniffer

$(BIN_PREFIX)cpp-sniffer: $(CLI_OBJECTS) $(CORE_OBJECTS)
	$(CXX) $(LDFLAGS) -pthread $^ $(SPDLOG_LIBS) $(LDLIBS) -o $@

$(BIN_PREFIX)sniffer-test: $(TEST_OBJECTS) $(CORE_OBJECTS) $(LINUX_SOCKET_OBJECTS) $(HEX_REPLAY_OBJECTS) $(PCAP_REPLAY_OBJECTS) $(OBJECT_DIR)/src/config/config.o
	$(CXX) $(LDFLAGS) -pthread $^ $(GTEST_LIBS) $(SPDLOG_LIBS) $(LDLIBS) -o $@

$(BIN_PREFIX)sniffer-linux-test: $(LINUX_TEST_OBJECT) $(LINUX_SOCKET_OBJECTS) \
		$(OBJECT_DIR)/src/capture/common/ethernet_frame.o $(LOGGER_OBJECT)
	$(CXX) $(LDFLAGS) -pthread $(LINUX_TEST_WRAPS) $^ $(GTEST_LIBS) $(SPDLOG_LIBS) $(LDLIBS) -o $@

$(LOGGER_OBJECT): private CPPFLAGS += $(SPDLOG_CFLAGS)

$(OBJECT_DIR)/src/%.o: src/%.cpp
	mkdir -p $(@D)
	$(CXX) $(CPPFLAGS) -Iinclude $(CXXFLAGS) -std=c++14 -pthread -MMD -MP -c $< -o $@

$(OBJECT_DIR)/tests/%.o: tests/%.cpp
	mkdir -p $(@D)
	$(CXX) $(CPPFLAGS) -Iinclude $(CXXFLAGS) -std=$(TEST_STD) -pthread -MMD -MP -c $< -o $@

$(OBJECT_DIR)/benchmarks/%.o: benchmarks/%.cpp
	mkdir -p $(@D)
	$(CXX) $(CPPFLAGS) -Iinclude $(CXXFLAGS) -std=c++14 -pthread -MMD -MP -c $< -o $@

sniffer-benchmark: $(BENCHMARK_OBJECTS) $(CORE_OBJECTS)
	$(CXX) $(LDFLAGS) -pthread $^ $(BENCHMARK_LIBS) $(SPDLOG_LIBS) $(LDLIBS) -o $@

benchmark: sniffer-benchmark
	./sniffer-benchmark

test: $(BIN_PREFIX)sniffer-test $(BIN_PREFIX)sniffer-linux-test
	./$(BIN_PREFIX)sniffer-test
	./$(BIN_PREFIX)sniffer-linux-test

coverage:
	$(RM) -r $(COVERAGE_DIR)
	$(MAKE) OBJECT_DIR=$(COVERAGE_DIR)/obj BIN_PREFIX=$(COVERAGE_DIR)/ \
		CXXFLAGS="$(CXXFLAGS) -O0 -g --coverage -fprofile-update=atomic" \
		LDFLAGS="$(LDFLAGS) --coverage" all test
	PACKETLENS_BINARY=$(COVERAGE_DIR)/cpp-sniffer python3 tests/check_pcap_replay.py
	mkdir -p $(COVERAGE_DIR)/report
	$(GCOVR) --root . --filter '^(src|include)/' --print-summary \
		--html-details $(COVERAGE_DIR)/report/index.html \
		--cobertura $(COVERAGE_DIR)/report/coverage.xml $(COVERAGE_DIR)/obj

package: $(PACKAGE)

$(PACKAGE): cpp-sniffer README.md config/example.conf
	mkdir -p $(@D)
	tar -czf $@.tmp $^
	mv $@.tmp $@

clean:
	$(RM) -r build
	$(RM) cpp-sniffer sniffer-test sniffer-linux-test sniffer-benchmark main.o sniffer.o sniffer_test.o

-include $(CORE_OBJECTS:.o=.d) $(CLI_OBJECTS:.o=.d) $(TEST_OBJECTS:.o=.d) \
         $(BENCHMARK_OBJECTS:.o=.d) $(LINUX_TEST_OBJECT:.o=.d)
