#include "fmcos/pn532.hpp"

#include <cerrno>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <poll.h>
#include <stdexcept>
#include <termios.h>
#include <unistd.h>

#include <algorithm>
#include <memory>

namespace fmcos {

namespace {

int baud_to_speed(int baud) {
    switch (baud) {
        case 9600: return B9600;
        case 19200: return B19200;
        case 38400: return B38400;
        case 57600: return B57600;
        case 115200: return B115200;
        case 230400: return B230400;
#ifdef B460800
        case 460800: return B460800;
#endif
#ifdef B921600
        case 921600: return B921600;
#endif
        default: throw std::invalid_argument("unsupported PN532 serial baud rate");
    }
}

uint8_t checksum(const Bytes& data, size_t begin, size_t end) {
    uint8_t sum = 0;
    for (size_t i = begin; i < end; ++i) sum = static_cast<uint8_t>(sum + data[i]);
    return static_cast<uint8_t>(~sum + 1);
}

}  // namespace

struct Pn532::Impl {
    std::string device;
    int fd = -1;
    int baud = 115200;
    uint8_t max_targets = 1;
    uint16_t poll_timeout = 500;
    int io_timeout_ms = 2000;
    bool target_active = false;

    ~Impl() { close_port(); }

    void close_port() {
        if (fd >= 0) {
            ::close(fd);
            fd = -1;
        }
        target_active = false;
    }

    void write_all(const Bytes& data) {
        size_t off = 0;
        while (off < data.size()) {
            ssize_t n = ::write(fd, data.data() + off, data.size() - off);
            if (n < 0) {
                if (errno == EINTR) continue;
                throw std::runtime_error(std::string("PN532 serial write failed: ") +
                                         std::strerror(errno));
            }
            off += static_cast<size_t>(n);
        }
    }

    bool read_byte(uint8_t& out, std::chrono::steady_clock::time_point deadline) {
        for (;;) {
            auto now = std::chrono::steady_clock::now();
            if (now >= deadline) return false;
            int remaining_ms = static_cast<int>(
                std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count());
            if (remaining_ms <= 0) remaining_ms = 1;
            struct pollfd pfd {};
            pfd.fd = fd;
            pfd.events = POLLIN;
            int rc = ::poll(&pfd, 1, remaining_ms);
            if (rc < 0) {
                if (errno == EINTR) continue;
                throw std::runtime_error(std::string("PN532 poll failed: ") +
                                         std::strerror(errno));
            }
            if (rc == 0) continue;
            if (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) {
                throw std::runtime_error("PN532 serial device disconnected");
            }
            if (pfd.revents & POLLIN) {
                ssize_t n = ::read(fd, &out, 1);
                if (n == 1) return true;
                if (n < 0 && errno != EINTR && errno != EAGAIN) {
                    throw std::runtime_error(std::string("PN532 serial read failed: ") +
                                             std::strerror(errno));
                }
            }
        }
    }

    struct Frame {
        Bytes data;  // TFI + payload (without checksum)
        Bytes raw;
    };

    bool try_parse_frame(const Bytes& buf, Frame& out, size_t& consumed) {
        // Locate preamble 00 00 FF. Keep a trailing partial preamble so that
        // byte-by-byte reads are not discarded.
        size_t start = 0;
        for (;;) {
            if (buf.size() < start + 3) {
                consumed = start;
                return false;
            }
            if (buf[start] == 0x00 && buf[start + 1] == 0x00 && buf[start + 2] == 0xFF) {
                break;
            }
            ++start;
        }
        if (buf.size() < start + 5) {
            consumed = start;
            return false;
        }
        uint8_t len = buf[start + 3];
        uint8_t lcs = buf[start + 4];
        // Special ACK frame: 00 00 FF 00 FF 00. It uses LEN=0, LCS=FF and is
        // not covered by the normal LEN + LCS == 0 rule.
        if (len == 0) {
            if (lcs != 0xFF) {
                consumed = start + 1;
                return false;
            }
            if (buf.size() < start + 6) {
                consumed = start;
                return false;
            }
            if (buf[start + 5] != 0x00) {
                consumed = start + 1;
                return false;
            }
            out.data.clear();
            out.raw.assign(buf.begin() + static_cast<std::ptrdiff_t>(start),
                           buf.begin() + static_cast<std::ptrdiff_t>(start + 6));
            consumed = start + 6;
            return true;
        }
        if (static_cast<uint8_t>(len + lcs) != 0x00) {
            consumed = start + 1;
            return false;
        }
        // 3 preamble + LEN + LCS + payload(len) + DCS + postamble
        size_t total = start + 7 + len;
        if (buf.size() < total) {
            consumed = start;
            return false;
        }
        // Validate DCS: sum(TFI + DATA) + DCS == 0
        uint8_t sum = 0;
        for (size_t i = 0; i < static_cast<size_t>(len); ++i) {
            sum = static_cast<uint8_t>(sum + buf[start + 5 + i]);
        }
        uint8_t dcs = buf[start + 5 + len];
        if (static_cast<uint8_t>(sum + dcs) != 0 || buf[start + total - 1] != 0x00) {
            consumed = start + 1;
            return false;
        }
        out.data.assign(buf.begin() + static_cast<std::ptrdiff_t>(start + 5),
                        buf.begin() + static_cast<std::ptrdiff_t>(start + 5 + len));
        out.raw.assign(buf.begin() + static_cast<std::ptrdiff_t>(start),
                       buf.begin() + static_cast<std::ptrdiff_t>(total));
        consumed = total;
        return true;
    }

    Frame read_frame(int timeout_ms) {
        auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
        Bytes buf;
        size_t consumed = 0;
        while (std::chrono::steady_clock::now() < deadline) {
            uint8_t b = 0;
            if (!read_byte(b, deadline)) break;
            buf.push_back(b);
            Frame f;
            size_t used = 0;
            if (try_parse_frame(buf, f, used)) {
                if (used < buf.size()) buf.erase(buf.begin(), buf.begin() + used);
                (void)consumed;
                return f;
            }
            if (used > 0 && used <= buf.size()) buf.erase(buf.begin(), buf.begin() + used);
        }
        throw std::runtime_error("PN532 response timeout");
    }

    Frame send_frame(const Bytes& payload, bool expect_ack = true) {
        Bytes frame;
        frame.reserve(payload.size() + 8);
        frame.push_back(0x00);
        frame.push_back(0x00);
        frame.push_back(0xFF);
        uint8_t len = static_cast<uint8_t>(payload.size());
        frame.push_back(len);
        frame.push_back(static_cast<uint8_t>(~len + 1));
        frame.insert(frame.end(), payload.begin(), payload.end());
        frame.push_back(checksum(frame, 5, 5 + payload.size()));
        frame.push_back(0x00);
        // PN532 HSU wake-up sequence, required before each frame on modules
        // that return to power-down between commands.
        static const uint8_t kWakeup[] = {0x55, 0x55, 0x00, 0x00, 0x00, 0x00, 0x00};
        
        // Flush any pending data before sending new command.
        // This handles cases where a previous InListPassiveTarget timed out
        // and may have left the PN532 in a waiting state.
        tcflush(fd, TCIFLUSH);
        
        Bytes tx;
        tx.reserve(sizeof(kWakeup) + frame.size());
        tx.insert(tx.end(), kWakeup, kWakeup + sizeof(kWakeup));
        tx.insert(tx.end(), frame.begin(), frame.end());
        write_all(tx);
        if (!expect_ack) return Frame{};
        Frame ack = read_frame(io_timeout_ms);
        if (!ack.raw.empty() && ack.raw.size() == 6 && ack.data.empty()) {
            // ACK received.
        } else if (!ack.data.empty() && ack.data.size() >= 2) {
            // Some adapters skip ACK; treat as response.
            return ack;
        }
        Frame resp = read_frame(io_timeout_ms);
        return resp;
    }

    Bytes command(const Bytes& cmd_body) {
        if (fd < 0) throw std::runtime_error("PN532 serial port is not open");
        Bytes payload;
        payload.reserve(cmd_body.size() + 1);
        payload.push_back(0xD4);
        payload.insert(payload.end(), cmd_body.begin(), cmd_body.end());
        Frame resp = send_frame(payload);
        if (resp.data.size() < 2 || resp.data[0] != 0xD5) {
            throw std::runtime_error("PN532 invalid response frame (missing 0xD5 TFI)");
        }
        // PN532 response command byte is request command + 1.
        uint8_t expected = static_cast<uint8_t>(cmd_body[0] + 1);
        if (resp.data[1] != expected) {
            char msg[64];
            std::snprintf(msg, sizeof(msg), "PN532 unexpected response command 0x%02X (wanted 0x%02X)",
                          resp.data[1], expected);
            throw std::runtime_error(msg);
        }
        return Bytes(resp.data.begin() + 2, resp.data.end());
    }
};

Pn532::Pn532() : impl_(std::make_unique<Impl>()) {}
Pn532::~Pn532() = default;

void Pn532::open(const std::string& device, int baud) {
    Options opt;
    opt.device = device;
    opt.baud = baud;
    open(opt);
}

void Pn532::open(const Options& options) {
    impl_->close_port();
    int fd = ::open(options.device.c_str(), O_RDWR | O_NOCTTY | O_NONBLOCK);
    if (fd < 0) {
        throw std::runtime_error("cannot open PN532 device " + options.device + ": " +
                                 std::strerror(errno));
    }
    struct termios tio {};
    if (tcgetattr(fd, &tio) != 0) {
        int e = errno;
        ::close(fd);
        throw std::runtime_error(std::string("tcgetattr failed: ") + std::strerror(e));
    }
    cfmakeraw(&tio);
    cfsetispeed(&tio, baud_to_speed(options.baud));
    cfsetospeed(&tio, baud_to_speed(options.baud));
    tio.c_cflag |= (CLOCAL | CREAD);
    tio.c_cflag &= ~(CSTOPB | PARENB | CRTSCTS);
    tio.c_cc[VMIN] = 0;
    tio.c_cc[VTIME] = 0;
    if (tcsetattr(fd, TCSANOW, &tio) != 0) {
        int e = errno;
        ::close(fd);
        throw std::runtime_error(std::string("tcsetattr failed: ") + std::strerror(e));
    }
    tcflush(fd, TCIOFLUSH);
    // Restore blocking mode for poll/read usage.
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0) fcntl(fd, F_SETFL, flags & ~O_NONBLOCK);
    impl_->fd = fd;
    impl_->device = options.device;
    impl_->baud = options.baud;
    impl_->max_targets = options.max_targets;
    impl_->poll_timeout = options.poll_timeout;
    impl_->io_timeout_ms = options.io_timeout_ms;
    impl_->target_active = false;
}

void Pn532::close() { impl_->close_port(); }
bool Pn532::is_open() const { return impl_->fd >= 0; }

void Pn532::set_io_timeout_ms(int timeout_ms) { impl_->io_timeout_ms = timeout_ms; }
void Pn532::set_max_targets(uint8_t max_targets) { impl_->max_targets = max_targets; }
void Pn532::set_poll_timeout(uint16_t timeout) { impl_->poll_timeout = timeout; }

Bytes Pn532::command(const Bytes& command_data) { return impl_->command(command_data); }

void Pn532::sam_configuration() {
    // SAMConfiguration: mode=normal(0x01), timeout=0x14 (1s), IRQ=0x01
    impl_->command(Bytes{0x14, 0x01, 0x14, 0x01});
}

std::vector<Bytes> Pn532::list_passive_targets() {
    Bytes cmd;
    cmd.push_back(0x4A);
    cmd.push_back(impl_->max_targets);
    cmd.push_back(0x00);  // 106 kbps type A
    Bytes resp;
    try {
        resp = impl_->command(cmd);
    } catch (const std::runtime_error& e) {
        // The PN532 does not send a response to InListPassiveTarget when no
        // card is in the field; it stays polling until a card appears or the
        // command is aborted by the next command.
        if (std::string(e.what()) == "PN532 response timeout") {
            impl_->target_active = false;
            return {};
        }
        throw;
    }
    std::vector<Bytes> uids;
    if (resp.empty()) return uids;
    uint8_t count = resp[0];
    size_t pos = 1;
    for (uint8_t i = 0; i < count && pos < resp.size(); ++i) {
        if (pos + 2 > resp.size()) break;
        // Tg (1 byte), SENS_RES (2 bytes), SEL_RES (1 byte), NFCIDLength (1 byte), NFCID...
        uint8_t tg = resp[pos];
        (void)tg;
        pos += 1;
        if (pos + 2 > resp.size()) break;
        pos += 2;  // SENS_RES
        if (pos + 1 > resp.size()) break;
        pos += 1;  // SEL_RES
        if (pos + 1 > resp.size()) break;
        uint8_t id_len = resp[pos++];
        if (pos + id_len > resp.size()) break;
        Bytes uid(resp.begin() + static_cast<std::ptrdiff_t>(pos),
                  resp.begin() + static_cast<std::ptrdiff_t>(pos + id_len));
        uids.push_back(uid);
        pos += id_len;
        // ATS length if present
        if (pos < resp.size()) {
            uint8_t ats_len = resp[pos];
            if (pos + 1 + ats_len <= resp.size()) pos += 1 + ats_len;
            else pos = resp.size();
        }
    }
    impl_->target_active = !uids.empty();
    return uids;
}

Bytes Pn532::data_exchange(const Bytes& apdu) {
    if (impl_->fd < 0) throw std::runtime_error("PN532 serial port is not open");
    // InDataExchange: 0x40, Tg=0x01, data...
    Bytes cmd;
    cmd.reserve(apdu.size() + 2);
    cmd.push_back(0x40);
    cmd.push_back(0x01);
    cmd.insert(cmd.end(), apdu.begin(), apdu.end());
    
    // Try data exchange, with one retry on error after re-selecting the card.
    for (int attempt = 0; attempt < 2; ++attempt) {
        try {
            Bytes resp = impl_->command(cmd);
            if (resp.empty()) throw std::runtime_error("PN532 InDataExchange empty response");
            uint8_t status = resp[0];
            if (status != 0x00) {
                char msg[64];
                std::snprintf(msg, sizeof(msg), "PN532 InDataExchange failed (status 0x%02X)", status);
                throw std::runtime_error(msg);
            }
            return Bytes(resp.begin() + 1, resp.end());
        } catch (const std::runtime_error& e) {
            // On first attempt failure, try to clean up state and re-select the card.
            if (attempt == 0) {
                try {
                    impl_->target_active = false;
                    // Send InRelease to clean up any stale target state.
                    try {
                        impl_->command(Bytes{0x52, 0x01});  // InRelease target 1
                    } catch (...) {
                        // Ignore InRelease errors; just attempting cleanup.
                    }
                    // Re-select the card.
                    if (list_passive_targets().empty()) {
                        throw std::runtime_error("PN532: failed to re-select card (no card found)");
                    }
                    // Card re-selected successfully, retry the data exchange.
                    continue;
                } catch (...) {
                    // Re-selection failed, re-throw the original error.
                    throw e;
                }
            }
            // Second attempt also failed, re-throw.
            throw;
        }
    }
    // Should not reach here.
    throw std::runtime_error("PN532 InDataExchange failed after retry");
}

void Pn532::release() {
    if (impl_->fd < 0) return;
    try {
        // InRelease: 0x52, Tg=0x01
        impl_->command(Bytes{0x52, 0x01});
    } catch (...) {
    }
    impl_->target_active = false;
}

ApduTransport Pn532::transport() {
    return [this](const Bytes& apdu) -> Bytes {
        if (!impl_->target_active) {
            if (list_passive_targets().empty()) {
                throw std::runtime_error("PN532: no ISO14443A card present");
            }
        }
        return data_exchange(apdu);
    };
}

ApduTransport make_pn532_transport(const Pn532::Options& options) {
    auto pn = std::make_shared<Pn532>();
    pn->open(options);
    pn->sam_configuration();
    // Keep the Pn532 instance alive inside the callback.
    return [pn, options](const Bytes& apdu) -> Bytes {
        if (!pn->is_open()) pn->open(options);
        return pn->transport()(apdu);
    };
}

}  // namespace fmcos
