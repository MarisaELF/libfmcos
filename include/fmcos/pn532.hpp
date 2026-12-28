#pragma once

#include "fmcos/transport.hpp"
#include "fmcos/types.hpp"

#include <chrono>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

namespace fmcos {

/**
 * PN532 NFC controller connected over a serial port (UART).
 *
 * The transport implements the PN532 UART frame protocol (00 00 FF LEN LCS TFI
 * DATA DCS 00), activates one ISO14443A card and relays each command APDU via
 * InDataExchange.
 */
class Pn532 {
public:
    struct Options {
        std::string device = "/dev/ttyUSB0";
        int baud = 115200;
        uint8_t max_targets = 1;
        uint16_t poll_timeout = 500;
        int io_timeout_ms = 2000;
    };

    Pn532();
    ~Pn532();

    Pn532(const Pn532&) = delete;
    Pn532& operator=(const Pn532&) = delete;

    void open(const std::string& device, int baud = 115200);
    void open(const Options& options);
    void close();
    bool is_open() const;

    void set_io_timeout_ms(int timeout_ms);
    void set_max_targets(uint8_t max_targets);
    void set_poll_timeout(uint16_t timeout);  // units: ~0.36 ms per PN532 spec

    /** Send a PN532 command body (without TFI) and return the response body (without TFI). */
    Bytes command(const Bytes& command_data);

    /** Configure SAM as normal mode (no secure element). */
    void sam_configuration();

    /** InListPassiveTarget: returns activation info (UIDs) for up to max_targets cards. */
    std::vector<Bytes> list_passive_targets();

    /** InDataExchange against the first activated target. */
    Bytes data_exchange(const Bytes& apdu);

    /** Release any activated target. */
    void release();

    /** Returns an APDU transport callback bound to this Pn532 instance. */
    ApduTransport transport();

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

/** Convenience: open a PN532 serial device and return a Card-ready transport. */
ApduTransport make_pn532_transport(const Pn532::Options& options);

}  // namespace fmcos
