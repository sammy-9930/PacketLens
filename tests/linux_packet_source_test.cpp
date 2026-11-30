#include "sniffer/capture/linux_socket/linux_packet_source.h"

#include <arpa/inet.h>
#include <gmock/gmock.h>
#include <gtest/gtest.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <net/if_arp.h>
#include <poll.h>
#include <sys/socket.h>

#include <cerrno>
#include <cstring>
#include <system_error>

namespace {

using testing::_;
using testing::InSequence;
using testing::Return;

constexpr int packet_fd = 1234;

class MockKernel {
public:
    MOCK_METHOD(unsigned, interface_index, (const char*));
    MOCK_METHOD(int, open_socket, (int, int, int));
    MOCK_METHOD(int, bind_socket, (const sockaddr*, socklen_t));
    MOCK_METHOD(int, poll_socket, (pollfd*, nfds_t, int));
    MOCK_METHOD(ssize_t, receive, (void*, std::size_t, int, sockaddr*, socklen_t*));
    MOCK_METHOD(int, statistics, (int, int, void*, socklen_t*));
    MOCK_METHOD(int, close_socket, ());
};

MockKernel* kernel = nullptr;

class LinuxPacketSourceKernelTest : public testing::Test {
protected:
    void SetUp() override { kernel = &mock_; }
    void TearDown() override { kernel = nullptr; }

    void expect_open(LinuxPacketSource::Mode mode) {
        EXPECT_CALL(mock_, interface_index(testing::StrEq("test0"))).WillOnce(Return(7));
        const int type = mode == LinuxPacketSource::Mode::cooked ? SOCK_DGRAM : SOCK_RAW;
        EXPECT_CALL(mock_, open_socket(AF_PACKET, type | SOCK_CLOEXEC, 0))
            .WillOnce(Return(packet_fd));
        EXPECT_CALL(mock_, bind_socket(_, sizeof(sockaddr_ll)))
            .WillOnce([](const sockaddr* address, socklen_t) {
                const auto* link = reinterpret_cast<const sockaddr_ll*>(address);
                EXPECT_EQ(AF_PACKET, link->sll_family);
                EXPECT_EQ(ETH_P_ALL, ntohs(link->sll_protocol));
                EXPECT_EQ(7, link->sll_ifindex);
                return 0;
            });
        EXPECT_CALL(mock_, close_socket()).WillOnce(Return(0));
    }

    testing::StrictMock<MockKernel> mock_;
};

}  // namespace

// Only this test executable redirects Linux packet-source calls. Other descriptors
// and socket families still use libc, including calls made by the test runtime.
extern "C" {
unsigned __real_if_nametoindex(const char*);
int __real_socket(int, int, int);
int __real_bind(int, const sockaddr*, socklen_t);
int __real_poll(pollfd*, nfds_t, int);
ssize_t __real_recvfrom(int, void*, std::size_t, int, sockaddr*, socklen_t*);
int __real_getsockopt(int, int, int, void*, socklen_t*);
int __real_close(int);

unsigned __wrap_if_nametoindex(const char* name) {
    return kernel && std::strcmp(name, "test0") == 0
        ? kernel->interface_index(name) : __real_if_nametoindex(name);
}

int __wrap_socket(int domain, int type, int protocol) {
    return kernel && domain == AF_PACKET
        ? kernel->open_socket(domain, type, protocol) : __real_socket(domain, type, protocol);
}

int __wrap_bind(int fd, const sockaddr* address, socklen_t size) {
    return kernel && fd == packet_fd
        ? kernel->bind_socket(address, size) : __real_bind(fd, address, size);
}

int __wrap_poll(pollfd* fds, nfds_t count, int timeout) {
    return kernel && count == 1 && fds[0].fd == packet_fd
        ? kernel->poll_socket(fds, count, timeout) : __real_poll(fds, count, timeout);
}

ssize_t __wrap_recvfrom(int fd, void* data, std::size_t size, int flags,
                        sockaddr* address, socklen_t* address_size) {
    return kernel && fd == packet_fd
        ? kernel->receive(data, size, flags, address, address_size)
        : __real_recvfrom(fd, data, size, flags, address, address_size);
}

int __wrap_getsockopt(int fd, int level, int option, void* value, socklen_t* size) {
    return kernel && fd == packet_fd
        ? kernel->statistics(level, option, value, size)
        : __real_getsockopt(fd, level, option, value, size);
}

int __wrap_close(int fd) {
    return kernel && fd == packet_fd ? kernel->close_socket() : __real_close(fd);
}
}

TEST_F(LinuxPacketSourceKernelTest, OpensCookedSocketAndReadsKernelDrops) {
    expect_open(LinuxPacketSource::Mode::cooked);
    EXPECT_CALL(mock_, receive(_, _, MSG_TRUNC, _, _))
        .WillOnce([](void* data, std::size_t, int, sockaddr* address, socklen_t* size) {
            EXPECT_EQ(sizeof(sockaddr_ll), *size);
            static_cast<std::uint8_t*>(data)[0] = 0x45;
            reinterpret_cast<sockaddr_ll*>(address)->sll_protocol = htons(ETH_P_IP);
            return 1;
        });
    EXPECT_CALL(mock_, statistics(SOL_PACKET, PACKET_STATISTICS, _, _))
        .WillOnce([](int, int, void* value, socklen_t* size) {
            EXPECT_EQ(sizeof(tpacket_stats), *size);
            static_cast<tpacket_stats*>(value)->tp_drops = 3;
            return 0;
        });

    LinuxPacketSource source("test0");
    Packet packet{};
    ASSERT_TRUE(source.next(packet));
    EXPECT_EQ(ETH_P_IP, packet.ether_type);
    EXPECT_THAT(packet.bytes, testing::ElementsAre(0x45));
    EXPECT_EQ(3u, source.kernel_drops());
}

TEST_F(LinuxPacketSourceKernelTest, SkipsTruncatedAndUnsupportedFramesInRawMode) {
    expect_open(LinuxPacketSource::Mode::raw_ethernet);
    EXPECT_CALL(mock_, receive(_, _, MSG_TRUNC, _, _))
        .WillOnce([](void*, std::size_t size, int, sockaddr*, socklen_t*) { return size + 1; })
        .WillOnce([](void*, std::size_t, int, sockaddr* address, socklen_t*) {
            reinterpret_cast<sockaddr_ll*>(address)->sll_hatype = ARPHRD_NONE;
            return 1;
        })
        .WillOnce([](void*, std::size_t, int, sockaddr* address, socklen_t*) {
            reinterpret_cast<sockaddr_ll*>(address)->sll_hatype = ARPHRD_ETHER;
            return 1;
        })
        .WillOnce([](void* data, std::size_t, int, sockaddr* address, socklen_t*) {
            reinterpret_cast<sockaddr_ll*>(address)->sll_hatype = ARPHRD_LOOPBACK;
            const std::uint8_t frame[] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 8, 0, 0x45};
            std::memcpy(data, frame, sizeof(frame));
            return sizeof(frame);
        });

    LinuxPacketSource source("test0", LinuxPacketSource::Mode::raw_ethernet);
    Packet packet{};
    ASSERT_TRUE(source.next(packet));
    EXPECT_EQ(ETH_P_IP, packet.ether_type);
    EXPECT_THAT(packet.bytes, testing::ElementsAre(0x45));
}

TEST_F(LinuxPacketSourceKernelTest, RetriesPollAndReceiveUntilStopIsRequested) {
    expect_open(LinuxPacketSource::Mode::cooked);
    std::atomic<bool> stop{false};
    {
        const InSequence sequence;
        EXPECT_CALL(mock_, poll_socket(_, 1, 250)).WillOnce(Return(0));
        EXPECT_CALL(mock_, poll_socket(_, 1, 250)).WillOnce([](pollfd*, nfds_t, int) {
            errno = EINTR;
            return -1;
        });
        EXPECT_CALL(mock_, poll_socket(_, 1, 250)).WillOnce(Return(1));
        EXPECT_CALL(mock_, receive(_, _, MSG_TRUNC | MSG_DONTWAIT, _, _))
            .WillOnce([](void*, std::size_t, int, sockaddr*, socklen_t*) {
                errno = EAGAIN;
                return -1;
            });
        EXPECT_CALL(mock_, poll_socket(_, 1, 250)).WillOnce([&](pollfd*, nfds_t, int) {
            stop = true;
            return 1;
        });
    }
    LinuxPacketSource source("test0");
    source.stop_on(stop);
    Packet packet{};
    EXPECT_FALSE(source.next(packet));
    EXPECT_FALSE(source.next(packet));
}

TEST_F(LinuxPacketSourceKernelTest, ClosesSocketWhenBindFails) {
    EXPECT_CALL(mock_, interface_index(_)).WillOnce(Return(7));
    EXPECT_CALL(mock_, open_socket(AF_PACKET, SOCK_DGRAM | SOCK_CLOEXEC, 0))
        .WillOnce(Return(packet_fd));
    EXPECT_CALL(mock_, bind_socket(_, _)).WillOnce([](const sockaddr*, socklen_t) {
        errno = EADDRNOTAVAIL;
        return -1;
    });
    EXPECT_CALL(mock_, close_socket()).WillOnce(Return(0));

    EXPECT_THROW(LinuxPacketSource("test0"), std::system_error);
}

TEST_F(LinuxPacketSourceKernelTest, PropagatesSocketCreationFailure) {
    EXPECT_CALL(mock_, interface_index(_)).WillOnce(Return(7));
    EXPECT_CALL(mock_, open_socket(AF_PACKET, SOCK_DGRAM | SOCK_CLOEXEC, 0))
        .WillOnce([](int, int, int) {
            errno = EPERM;
            return -1;
        });
    EXPECT_THROW(LinuxPacketSource("test0"), std::system_error);
}

TEST_F(LinuxPacketSourceKernelTest, PropagatesPollReceiveAndStatisticsFailures) {
    expect_open(LinuxPacketSource::Mode::cooked);
    EXPECT_CALL(mock_, receive(_, _, MSG_TRUNC, _, _))
        .WillOnce([](void*, std::size_t, int, sockaddr*, socklen_t*) {
            errno = EINTR;
            return -1;
        })
        .WillOnce([](void*, std::size_t, int, sockaddr*, socklen_t*) {
            errno = EIO;
            return -1;
        });
    EXPECT_CALL(mock_, poll_socket(_, 1, 250)).WillOnce([](pollfd*, nfds_t, int) {
        errno = EIO;
        return -1;
    });
    EXPECT_CALL(mock_, statistics(SOL_PACKET, PACKET_STATISTICS, _, _))
        .WillOnce([](int, int, void*, socklen_t*) {
            errno = EIO;
            return -1;
        });

    LinuxPacketSource source("test0");
    Packet packet{};
    EXPECT_THROW(source.next(packet), std::system_error);
    std::atomic<bool> stop{false};
    source.stop_on(stop);
    EXPECT_THROW(source.next(packet), std::system_error);
    EXPECT_THROW(source.kernel_drops(), std::system_error);
}
