#include "fmcos/transport.hpp"

#include <stdexcept>

namespace fmcos {

Bytes build_apdu(uint8_t cla, uint8_t ins, uint8_t p1, uint8_t p2, const Bytes& data,
                 std::optional<uint8_t> le) {
    if (data.size() > 255) throw std::invalid_argument("APDU command data exceeds 255 bytes");
    Bytes apdu;
    apdu.reserve(5 + data.size() + (le ? 1 : 0));
    apdu.push_back(cla);
    apdu.push_back(ins);
    apdu.push_back(p1);
    apdu.push_back(p2);
    if (!data.empty()) {
        apdu.push_back(static_cast<uint8_t>(data.size()));
        apdu.insert(apdu.end(), data.begin(), data.end());
    }
    if (le.has_value()) apdu.push_back(*le);
    return apdu;
}

Bytes build_apdu_lc(uint8_t cla, uint8_t ins, uint8_t p1, uint8_t p2, const Bytes& data) {
    if (data.size() > 255) throw std::invalid_argument("APDU command data exceeds 255 bytes");
    Bytes apdu;
    apdu.reserve(5 + data.size());
    apdu.push_back(cla);
    apdu.push_back(ins);
    apdu.push_back(p1);
    apdu.push_back(p2);
    apdu.push_back(static_cast<uint8_t>(data.size()));
    apdu.insert(apdu.end(), data.begin(), data.end());
    return apdu;
}

Card::Card(ApduTransport transport) : transport_(std::move(transport)) {}

void Card::set_transport(ApduTransport transport) { transport_ = std::move(transport); }

void Card::set_trace(TraceCallback callback) { trace_ = std::move(callback); }

void Card::clear_trace() { trace_ = nullptr; }

ApduResponse Card::transmit(const Bytes& command_apdu) const {
    if (!transport_) throw std::runtime_error("no APDU transport registered on Card");
    if (trace_) trace_(true, command_apdu);
    Bytes raw = transport_(command_apdu);
    if (trace_) trace_(false, raw);
    if (raw.size() < 2) {
        throw std::runtime_error("transport returned an invalid response APDU (" +
                                 std::to_string(raw.size()) + " bytes)");
    }
    return parse_response(raw);
}

ApduResponse Card::send(uint8_t cla, uint8_t ins, uint8_t p1, uint8_t p2, const Bytes& data,
                        std::optional<uint8_t> le) const {
    return transmit(build_apdu(cla, ins, p1, p2, data, le));
}

ApduResponse Card::send_with_lc(uint8_t cla, uint8_t ins, uint8_t p1, uint8_t p2,
                                const Bytes& data) const {
    return transmit(build_apdu_lc(cla, ins, p1, p2, data));
}

}  // namespace fmcos
