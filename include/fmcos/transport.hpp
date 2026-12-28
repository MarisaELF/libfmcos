#pragma once

#include "fmcos/types.hpp"

#include <functional>
#include <optional>

namespace fmcos {

/** Callback taking one command APDU, returning one raw response APDU (data || SW1 || SW2). */
using ApduTransport = std::function<Bytes(const Bytes&)>;

/** Optional trace callback: outgoing=true for command APDU, false for response APDU. */
using TraceCallback = std::function<void(bool outgoing, const Bytes& apdu)>;

/** Build a short case 1/2/3/4 command APDU. Lc is emitted only when data is non-empty. */
Bytes build_apdu(uint8_t cla, uint8_t ins, uint8_t p1, uint8_t p2, const Bytes& data = {},
                 std::optional<uint8_t> le = std::nullopt);

/** Build a raw APDU that always has an explicit Lc byte even when data is empty. */
Bytes build_apdu_lc(uint8_t cla, uint8_t ins, uint8_t p1, uint8_t p2, const Bytes& data);

/**
 * Logical FMCOS card bound to an APDU transport callback.
 * The callback may be swapped at runtime; tracing is optional.
 */
class Card {
public:
    Card() = default;
    explicit Card(ApduTransport transport);

    void set_transport(ApduTransport transport);
    bool has_transport() const { return static_cast<bool>(transport_); }

    void set_trace(TraceCallback callback);
    void clear_trace();
    bool tracing() const { return static_cast<bool>(trace_); }

    /** Send raw bytes and parse response; throws on transport/protocol framing errors. */
    ApduResponse transmit(const Bytes& command_apdu) const;

    /** Convenience wrapper around build_apdu(). */
    ApduResponse send(uint8_t cla, uint8_t ins, uint8_t p1, uint8_t p2, const Bytes& data = {},
                      std::optional<uint8_t> le = std::nullopt) const;

    /** Convenience wrapper that always includes Lc. */
    ApduResponse send_with_lc(uint8_t cla, uint8_t ins, uint8_t p1, uint8_t p2,
                              const Bytes& data) const;

private:
    ApduTransport transport_;
    TraceCallback trace_;
};

}  // namespace fmcos
