#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace fmcos {

using Bytes = std::vector<uint8_t>;

/** Convert bytes to hexadecimal. */
std::string to_hex(const Bytes& data, bool spaced = false, bool upper = false);

/** Parse hexadecimal text. Whitespace, ':' and '-' separators are ignored. */
Bytes from_hex(std::string_view text);
std::optional<Bytes> try_from_hex(std::string_view text);

/** Big-endian scalar helpers. */
uint16_t read_be16(const uint8_t* p);
uint32_t read_be24(const uint8_t* p);
uint32_t read_be32(const uint8_t* p);
Bytes be16(uint16_t value);
Bytes be24(uint32_t value);
Bytes be32(uint32_t value);

/** Convert bytes to/from an ASCII string (useful for DF names). */
std::string bytes_to_string(const Bytes& data);
Bytes string_to_bytes(std::string_view text);

/** Time/date helpers in packed BCD as used by PBOC/FMCOS transaction commands. */
Bytes bcd_date(int year, int month, int day);       // YYYYMMDD -> 4 bytes
Bytes bcd_time(int hour, int minute, int second);  // HHMMSS   -> 3 bytes

enum class Sw : uint16_t {
    Ok = 0x9000,
    DataMaybeIncorrect = 0x6281,
    SelectInvalidOrKeyError = 0x6283,
    VerifyFailed = 0x63C0,  // low nibble = remaining tries, masked for comparison
    StateNotChanged = 0x6400,
    EepromWriteFailed = 0x6581,
    WrongLength = 0x6700,
    ClaNotSupported = 0x6900,
    InvalidState = 0x6901,
    IncompatibleFileStructure = 0x6981,
    SecurityStatusNotSatisfied = 0x6982,
    AuthenticationBlocked = 0x6983,
    ConditionsNotSatisfied = 0x6985,
    NoSecureMessaging = 0x6987,
    SecureMessagingDataIncorrect = 0x6988,
    WrongData = 0x6A80,
    FunctionNotSupported = 0x6A81,
    FileNotFound = 0x6A82,
    RecordNotFound = 0x6A83,
    NotEnoughSpace = 0x6A84,
    IncorrectP1P2 = 0x6A86,
    KeyNotFound = 0x6A88,
    OffsetOutsideFile = 0x6B00,
    WrongLe = 0x6C00,       // low byte = actual length
    InvalidCla = 0x6E00,
    InvalidData = 0x6F00,
    MacInvalid = 0x9302,
    ApplicationLocked = 0x9303,
    AmountInsufficient = 0x9401,
    KeyIndexUnsupported = 0x9403,
    RequiredMacUnavailable = 0x9406,
};

/** Human-readable description of a status word (section 6.2 of the manual). */
std::string status_word_name(uint16_t sw);
inline std::string status_word_name(uint8_t sw1, uint8_t sw2) {
    return status_word_name(static_cast<uint16_t>((sw1 << 8) | sw2));
}

struct ApduResponse {
    uint8_t sw1 = 0;
    uint8_t sw2 = 0;
    Bytes data;  // response data without SW1/SW2

    uint16_t sw() const { return static_cast<uint16_t>((sw1 << 8) | sw2); }
    bool ok() const { return sw1 == 0x90 && sw2 == 0x00; }
    bool warning() const { return sw1 == 0x62; }
    bool verify_failed() const { return sw1 == 0x63 && (sw2 & 0xF0) == 0xC0; }
    int remaining_tries() const { return verify_failed() ? (sw2 & 0x0F) : -1; }
    /** For SW=6Cxx, returns xx (actual length), otherwise nullopt. */
    std::optional<uint8_t> corrected_le() const {
        if (sw1 == 0x6C) return sw2;
        return std::nullopt;
    }
};

/** Split a raw response APDU (data || SW1 || SW2) into fields. */
ApduResponse parse_response(const Bytes& raw);

/** Response plus parsed command-specific fields. */
struct CommandResponse {
    uint8_t sw1 = 0;
    uint8_t sw2 = 0;
    Bytes data;  // full response data field before command-specific parsing

    uint16_t sw() const { return static_cast<uint16_t>((sw1 << 8) | sw2); }
    bool ok() const { return sw1 == 0x90 && sw2 == 0x00; }
    bool warning() const { return sw1 == 0x62; }
    bool verify_failed() const { return sw1 == 0x63 && (sw2 & 0xF0) == 0xC0; }
    int remaining_tries() const { return verify_failed() ? (sw2 & 0x0F) : -1; }
    std::optional<uint8_t> corrected_le() const {
        if (sw1 == 0x6C) return sw2;
        return std::nullopt;
    }
    void set(const ApduResponse& r) {
        sw1 = r.sw1;
        sw2 = r.sw2;
        data = r.data;
    }
};

/** BER-TLV item. Tags longer than one byte are stored in tag (e.g. 0x9F0C). */
struct Tlv {
    uint32_t tag = 0;
    Bytes value;
    std::vector<Tlv> children;
};

std::vector<Tlv> parse_tlv(const Bytes& data);
const Tlv* find_tlv(const std::vector<Tlv>& items, uint32_t tag);
std::optional<Bytes> find_tlv_value(const std::vector<Tlv>& items, uint32_t tag);

}  // namespace fmcos
