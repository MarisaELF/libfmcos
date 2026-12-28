#include "fmcos/types.hpp"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <iomanip>
#include <sstream>
#include <stdexcept>

namespace fmcos {

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

std::string to_hex(const Bytes& data, bool spaced, bool upper) {
    static const char* low = "0123456789abcdef";
    static const char* up = "0123456789ABCDEF";
    const char* table = upper ? up : low;
    std::string out;
    out.reserve(data.size() * (spaced ? 3 : 2));
    for (size_t i = 0; i < data.size(); ++i) {
        if (spaced && i) out.push_back(' ');
        out.push_back(table[data[i] >> 4]);
        out.push_back(table[data[i] & 0x0F]);
    }
    return out;
}

Bytes from_hex(std::string_view text) {
    Bytes out;
    int high = -1;
    for (char c : text) {
        if (std::isspace(static_cast<unsigned char>(c)) || c == ':' || c == '-' || c == '_') continue;
        int n = hex_nibble(c);
        if (n < 0) throw std::invalid_argument(std::string("invalid hexadecimal character: ") + c);
        if (high < 0) {
            high = n;
        } else {
            out.push_back(static_cast<uint8_t>((high << 4) | n));
            high = -1;
        }
    }
    if (high >= 0) throw std::invalid_argument("odd number of hexadecimal digits");
    return out;
}

std::optional<Bytes> try_from_hex(std::string_view text) {
    try {
        return from_hex(text);
    } catch (const std::exception&) {
        return std::nullopt;
    }
}

uint16_t read_be16(const uint8_t* p) {
    return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) | p[1]);
}

uint32_t read_be24(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 16) | (static_cast<uint32_t>(p[1]) << 8) | p[2];
}

uint32_t read_be32(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) | p[3];
}

Bytes be16(uint16_t value) {
    return {static_cast<uint8_t>(value >> 8), static_cast<uint8_t>(value & 0xFF)};
}

Bytes be24(uint32_t value) {
    return {static_cast<uint8_t>((value >> 16) & 0xFF), static_cast<uint8_t>((value >> 8) & 0xFF),
            static_cast<uint8_t>(value & 0xFF)};
}

Bytes be32(uint32_t value) {
    return {static_cast<uint8_t>((value >> 24) & 0xFF), static_cast<uint8_t>((value >> 16) & 0xFF),
            static_cast<uint8_t>((value >> 8) & 0xFF), static_cast<uint8_t>(value & 0xFF)};
}

std::string bytes_to_string(const Bytes& data) {
    return std::string(data.begin(), data.end());
}

Bytes string_to_bytes(std::string_view text) {
    return Bytes(text.begin(), text.end());
}

static uint8_t to_bcd(int value) {
    if (value < 0 || value > 99) throw std::invalid_argument("BCD value out of range");
    return static_cast<uint8_t>(((value / 10) << 4) | (value % 10));
}

Bytes bcd_date(int year, int month, int day) {
    if (year < 0 || year > 9999) throw std::invalid_argument("year out of range");
    return {to_bcd(year / 100), to_bcd(year % 100), to_bcd(month), to_bcd(day)};
}

Bytes bcd_time(int hour, int minute, int second) {
    return {to_bcd(hour), to_bcd(minute), to_bcd(second)};
}

std::string status_word_name(uint16_t sw) {
    auto exact = [&](Sw candidate) { return sw == static_cast<uint16_t>(candidate); };
    if (exact(Sw::Ok)) return "正确执行";
    if (sw == 0x6281) return "回送的数据可能错误";
    if (sw == 0x6283) return "选择文件无效，文件或密钥校验错误";
    if ((sw & 0xFFF0) == 0x63C0) return "校验失败，剩余可试次数 " + std::to_string(sw & 0x0F);
    if (exact(Sw::StateNotChanged)) return "状态标志未改变";
    if (exact(Sw::EepromWriteFailed)) return "写 EEPROM 不成功";
    if (exact(Sw::WrongLength)) return "错误的长度";
    if (exact(Sw::ClaNotSupported)) return "CLA 与线路保护要求不匹配";
    if (exact(Sw::InvalidState)) return "无效的状态";
    if (exact(Sw::IncompatibleFileStructure)) return "命令与文件结构不相容";
    if (exact(Sw::SecurityStatusNotSatisfied)) return "不满足安全状态";
    if (exact(Sw::AuthenticationBlocked)) return "认证方式/密钥已锁死";
    if (exact(Sw::ConditionsNotSatisfied)) return "使用条件不满足";
    if (exact(Sw::NoSecureMessaging)) return "无安全报文";
    if (exact(Sw::SecureMessagingDataIncorrect)) return "安全报文数据项不正确";
    if (exact(Sw::WrongData)) return "数据域参数错误";
    if (exact(Sw::FunctionNotSupported)) return "功能不支持，或卡中无 MF，或卡片/应用已锁定";
    if (exact(Sw::FileNotFound)) return "文件未找到";
    if (exact(Sw::RecordNotFound)) return "记录未找到";
    if (exact(Sw::NotEnoughSpace)) return "文件无足够空间";
    if (exact(Sw::IncorrectP1P2)) return "参数 P1/P2 错误";
    if (exact(Sw::KeyNotFound)) return "密钥未找到";
    if (exact(Sw::OffsetOutsideFile)) return "偏移量超出文件或达到 Le 前文件结束";
    if ((sw & 0xFF00) == 0x6C00) return "Le 错误，实际长度为 " + std::to_string(sw & 0xFF);
    if (exact(Sw::InvalidCla)) return "无效的 CLA";
    if (exact(Sw::InvalidData)) return "数据无效";
    if (exact(Sw::MacInvalid)) return "MAC 错误";
    if (exact(Sw::ApplicationLocked)) return "应用已被锁定";
    if (exact(Sw::AmountInsufficient)) return "金额不足";
    if (exact(Sw::KeyIndexUnsupported)) return "密钥索引不支持/密钥未找到";
    if (exact(Sw::RequiredMacUnavailable)) return "所需的 MAC 不可用";
    if (sw == 0x6A85) return "使用条件不满足";
    return "未知状态码";
}

ApduResponse parse_response(const Bytes& raw) {
    if (raw.size() < 2) throw std::invalid_argument("response APDU shorter than 2 bytes");
    ApduResponse r;
    r.sw1 = raw[raw.size() - 2];
    r.sw2 = raw[raw.size() - 1];
    r.data.assign(raw.begin(), raw.end() - 2);
    return r;
}

static std::vector<Tlv> parse_tlv_range(const Bytes& data, size_t begin, size_t end, bool& ok) {
    std::vector<Tlv> result;
    size_t pos = begin;
    while (pos < end) {
        if (pos + 2 > end) {
            ok = false;
            return result;
        }
        uint8_t first = data[pos++];
        uint32_t tag = first;
        if ((first & 0x1F) == 0x1F) {
            bool done = false;
            for (int i = 0; i < 3 && pos < end; ++i) {
                uint8_t b = data[pos++];
                tag = (tag << 8) | b;
                if ((b & 0x80) == 0) {
                    done = true;
                    break;
                }
            }
            if (!done) {
                ok = false;
                return result;
            }
        }
        if (pos >= end) {
            ok = false;
            return result;
        }
        uint8_t len_byte = data[pos++];
        size_t length = 0;
        if ((len_byte & 0x80) == 0) {
            length = len_byte;
        } else {
            size_t n = len_byte & 0x7F;
            if (n == 0 || n > 3 || pos + n > end) {
                ok = false;
                return result;
            }
            for (size_t i = 0; i < n; ++i) length = (length << 8) | data[pos++];
        }
        if (pos + length > end) {
            ok = false;
            return result;
        }
        Tlv item;
        item.tag = tag;
        item.value.assign(data.begin() + static_cast<std::ptrdiff_t>(pos),
                          data.begin() + static_cast<std::ptrdiff_t>(pos + length));
        pos += length;
        bool constructed = (first & 0x20) != 0;
        if (constructed && !item.value.empty()) {
            bool child_ok = true;
            item.children = parse_tlv_range(item.value, 0, item.value.size(), child_ok);
            // If a constructed-looking tag is actually opaque vendor data, keep it as a leaf.
            if (!child_ok) item.children.clear();
        }
        result.push_back(std::move(item));
    }
    return result;
}

std::vector<Tlv> parse_tlv(const Bytes& data) {
    bool ok = true;
    return parse_tlv_range(data, 0, data.size(), ok);
}

const Tlv* find_tlv(const std::vector<Tlv>& items, uint32_t tag) {
    for (const auto& item : items) {
        if (item.tag == tag) return &item;
        if (!item.children.empty()) {
            if (const Tlv* nested = find_tlv(item.children, tag)) return nested;
        }
    }
    return nullptr;
}

std::optional<Bytes> find_tlv_value(const std::vector<Tlv>& items, uint32_t tag) {
    const Tlv* t = find_tlv(items, tag);
    if (!t) return std::nullopt;
    return t->value;
}

}  // namespace fmcos
