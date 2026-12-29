#include "fmcos/commands.hpp"

#include <algorithm>
#include <stdexcept>

namespace fmcos {

namespace {

void check_len(const Bytes& data, size_t expected, const char* name) {
    if (data.size() != expected) {
        throw std::invalid_argument(std::string(name) + " must be " + std::to_string(expected) +
                                    " bytes (got " + std::to_string(data.size()) + ")");
    }
}

void check_range(const Bytes& data, size_t min_len, size_t max_len, const char* name) {
    if (data.size() < min_len || data.size() > max_len) {
        throw std::invalid_argument(std::string(name) + " length must be " +
                                    std::to_string(min_len) + ".." + std::to_string(max_len) +
                                    " bytes");
    }
}

void check_protection(const LineProtection& lp) {
    if (!lp.enabled) return;
    if (lp.key.size() != 8 && lp.key.size() != 16 && lp.key.size() != 24) {
        throw std::invalid_argument("line protection key must be 8, 16 or 24 bytes");
    }
    if (lp.challenge.size() < 4) {
        throw std::invalid_argument("line protection requires a 4-byte GET CHALLENGE response");
    }
}

/** Send CASE3/4 command, transparently adding CLA=04, encrypted data and 4-byte MAC when enabled. */
ApduResponse transmit_protected_data(Card& card, uint8_t cla, uint8_t ins, uint8_t p1,
                                     uint8_t p2, const Bytes& payload, const LineProtection& lp,
                                     std::optional<uint8_t> le = std::nullopt) {
    if (!lp.enabled) return card.send(cla, ins, p1, p2, payload, le);
    check_protection(lp);
    Bytes field = lp.encrypt ? pboc_encrypt_data(lp.key, payload) : payload;
    if (field.size() + 4 > 255) throw std::invalid_argument("protected command data too long");
    uint8_t lc = static_cast<uint8_t>(field.size() + 4);
    Bytes mac = command_mac(lp.key, cla, ins, p1, p2, lc, field, lp.challenge);
    Bytes data = field;
    data.insert(data.end(), mac.begin(), mac.end());
    return card.transmit(build_apdu(static_cast<uint8_t>((cla & 0xF0) | 0x04), ins, p1, p2, data,
                                    le));
}

/** Send a no-data (CASE1/2) command with MAC-only line protection when enabled. */
ApduResponse transmit_protected_no_data(Card& card, uint8_t cla, uint8_t ins, uint8_t p1,
                                        uint8_t p2, const LineProtection& lp,
                                        std::optional<uint8_t> le) {
    if (!lp.enabled) return card.send(cla, ins, p1, p2, {}, le);
    check_protection(lp);
    Bytes mac = command_mac(lp.key, cla, ins, p1, p2, 4, {}, lp.challenge);
    return card.transmit(build_apdu(static_cast<uint8_t>((cla & 0xF0) | 0x04), ins, p1, p2, mac,
                                    le));
}

/** Split (encrypted data || 4-byte MAC) response and decrypt if requested. */
void split_protected_response(const LineProtection& lp, const Bytes& raw, Bytes& value,
                              Bytes& mac) {
    value = raw;
    mac.clear();
    if (!lp.enabled) return;
    if (raw.size() < 4) return;
    mac.assign(raw.end() - 4, raw.end());
    Bytes body(raw.begin(), raw.end() - 4);
    if (lp.encrypt && !body.empty()) {
        value = pboc_decrypt_data(lp.key, body);
    } else {
        value = std::move(body);
    }
}

void parse_load_init(InitializeForLoadResponse& r) {
    if (r.data.size() < 16) return;
    r.parsed = true;
    r.old_balance = read_be32(r.data.data());
    r.online_txn_seq = read_be16(r.data.data() + 4);
    r.key_version = r.data[6];
    r.algorithm_id = r.data[7];
    r.random.assign(r.data.begin() + 8, r.data.begin() + 12);
    r.mac1.assign(r.data.begin() + 12, r.data.begin() + 16);
}

void parse_purchase_init(InitializeForPurchaseResponse& r) {
    if (r.data.size() < 15) return;
    r.parsed = true;
    r.old_balance = read_be32(r.data.data());
    r.offline_txn_seq = read_be16(r.data.data() + 4);
    r.overdraft_limit = read_be24(r.data.data() + 6);
    r.key_version = r.data[9];
    r.algorithm_id = r.data[10];
    r.random.assign(r.data.begin() + 11, r.data.begin() + 15);
}

void parse_unload_init(InitializeForUnloadResponse& r) {
    if (r.data.size() < 16) return;
    r.parsed = true;
    r.old_balance = read_be32(r.data.data());
    r.online_txn_seq = read_be16(r.data.data() + 4);
    r.key_version = r.data[6];
    r.algorithm_id = r.data[7];
    r.random.assign(r.data.begin() + 8, r.data.begin() + 12);
    r.mac1.assign(r.data.begin() + 12, r.data.begin() + 16);
}

void parse_cash_init(InitializeForCashWithdrawResponse& r) {
    if (r.data.size() < 15) return;
    r.parsed = true;
    r.old_balance = read_be32(r.data.data());
    r.offline_txn_seq = read_be16(r.data.data() + 4);
    r.overdraft_limit = read_be24(r.data.data() + 6);
    r.key_version = r.data[9];
    r.algorithm_id = r.data[10];
    r.random.assign(r.data.begin() + 11, r.data.begin() + 15);
}

void parse_update_init(InitializeForUpdateResponse& r) {
    if (r.data.size() < 19) return;
    r.parsed = true;
    r.old_balance = read_be32(r.data.data());
    r.online_txn_seq = read_be16(r.data.data() + 4);
    r.old_overdraft_limit = read_be24(r.data.data() + 6);
    r.key_version = r.data[9];
    r.algorithm_id = r.data[10];
    r.random.assign(r.data.begin() + 11, r.data.begin() + 15);
    r.mac1.assign(r.data.begin() + 15, r.data.begin() + 19);
}

void parse_grey_lock_init(InitializeForGreyLockResponse& r) {
    if (r.data.size() < 15) return;
    r.parsed = true;
    r.old_balance = read_be32(r.data.data());
    r.online_txn_seq = read_be16(r.data.data() + 4);
    r.overdraft_limit = read_be24(r.data.data() + 6);
    r.key_version = r.data[9];
    r.algorithm_id = r.data[10];
    r.random.assign(r.data.begin() + 11, r.data.begin() + 15);
}

void parse_grey_unlock_init(InitializeForGreyUnlockResponse& r) {
    if (r.data.size() < 18) return;
    r.parsed = true;
    r.balance = read_be32(r.data.data());
    r.offline_txn_seq = read_be16(r.data.data() + 4);
    r.online_txn_seq = read_be16(r.data.data() + 6);
    r.key_version = r.data[8];
    r.algorithm_id = r.data[9];
    r.random.assign(r.data.begin() + 10, r.data.begin() + 14);
    r.mac1.assign(r.data.begin() + 14, r.data.begin() + 18);
}

void parse_debit(DebitResponse& r) {
    if (r.data.size() >= 4) r.tac.assign(r.data.begin(), r.data.begin() + 4);
    if (r.data.size() >= 8) r.mac2.assign(r.data.begin() + 4, r.data.begin() + 8);
}

void parse_grey_response(GreyLockResponse& r) {
    if (r.data.size() >= 4) r.gtac.assign(r.data.begin(), r.data.begin() + 4);
    if (r.data.size() >= 8) r.mac2.assign(r.data.begin() + 4, r.data.begin() + 8);
}

void parse_grey_unlock_response(GreyUnlockResponse& r) {
    if (r.data.size() >= 4) r.gtac.assign(r.data.begin(), r.data.begin() + 4);
    if (r.data.size() >= 8) r.mac2.assign(r.data.begin() + 4, r.data.begin() + 8);
}

ApduResponse send_mac_only(Card& card, uint8_t cla, uint8_t ins, uint8_t p1, uint8_t p2,
                           const Bytes& key, const Bytes& challenge) {
    if ((key.size() != 8 && key.size() != 16 && key.size() != 24) || challenge.size() < 4) {
        throw std::invalid_argument("auto MAC requires a DES key and a GET CHALLENGE response");
    }
    Bytes mac = command_mac(key, cla, ins, p1, p2, 4, {}, challenge);
    return card.send(cla, ins, p1, p2, mac);
}

}  // namespace

// ---------------------------------------------------------------------------
// 7.1 - 7.3
// ---------------------------------------------------------------------------

ExternalAuthenticateResponse external_authenticate(Card& card, uint8_t key_id,
                                                   const Bytes& encrypted_random) {
    check_len(encrypted_random, 8, "encrypted_random");
    ExternalAuthenticateResponse r;
    r.set(card.send(0x00, 0x82, 0x00, key_id, encrypted_random));
    return r;
}

GetChallengeResponse get_challenge(Card& card, uint8_t le) {
    GetChallengeResponse r;
    r.set(card.send(0x00, 0x84, 0x00, 0x00, {}, le));
    r.random = r.data;
    return r;
}

InternalAuthenticateResponse internal_authenticate(Card& card, InternalAuthMode mode,
                                                   uint8_t key_id, const Bytes& data) {
    InternalAuthenticateResponse r;
    r.mode = mode;
    r.key_id = key_id;
    r.set(card.send(0x00, 0x88, static_cast<uint8_t>(mode), key_id, data));
    r.result = r.data;
    return r;
}

// ---------------------------------------------------------------------------
// 7.4 SELECT
// ---------------------------------------------------------------------------

SelectResponse select(Card& card, uint8_t p1, const Bytes& data) {
    SelectResponse r;
    r.set(card.send(0x00, 0xA4, p1, 0x00, data));
    if (r.ok() || r.warning()) {
        r.tlvs = parse_tlv(r.data);
        const Tlv* fci = find_tlv(r.tlvs, 0x6F);
        if (fci) {
            r.has_fci = true;
            r.fci = r.data;
        }
        if (auto name = find_tlv_value(r.tlvs, 0x84)) r.df_name = *name;
        if (auto a5 = find_tlv(r.tlvs, 0xA5)) {
            if (const Tlv* sfi = find_tlv(a5->children, 0x88)) {
                if (!sfi->value.empty()) r.dir_sfi = sfi->value[0];
            }
        }
    }
    return r;
}

SelectResponse select_file_id(Card& card, uint16_t fid) {
    return select(card, 0x00, be16(fid));
}

SelectResponse select_by_name(Card& card, const Bytes& name) {
    return select(card, 0x04, name);
}

SelectResponse select_by_name(Card& card, std::string_view name) {
    return select_by_name(card, string_to_bytes(name));
}

SelectResponse select_mf(Card& card) { return select_file_id(card, 0x3F00); }

// ---------------------------------------------------------------------------
// 7.5 - 7.9 Files
// ---------------------------------------------------------------------------

static void encode_file_address(uint16_t offset, const std::optional<uint8_t>& short_file_id,
                                uint8_t& p1, uint8_t& p2) {
    if (short_file_id.has_value()) {
        uint8_t sfi = *short_file_id;
        if (sfi < 1 || sfi > 31) throw std::invalid_argument("short file id must be 1..31");
        if (offset > 0xFF) throw std::invalid_argument("short file id addressing allows offset 0..255");
        p1 = static_cast<uint8_t>(0x80 | sfi);
        p2 = static_cast<uint8_t>(offset);
    } else {
        if (offset > 0x7FFF) {
            throw std::invalid_argument("offset must be 0..32767 when P1 uses bit 8 as short-FID flag");
        }
        p1 = static_cast<uint8_t>(offset >> 8);
        p2 = static_cast<uint8_t>(offset & 0xFF);
    }
}

ReadBinaryResponse read_binary(Card& card, uint16_t offset, uint8_t le,
                               std::optional<uint8_t> short_file_id,
                               const LineProtection& protection) {
    uint8_t p1 = 0, p2 = 0;
    encode_file_address(offset, short_file_id, p1, p2);
    ReadBinaryResponse r;
    ApduResponse raw;
    if (protection.enabled) {
        std::optional<uint8_t> protected_le;
        if (le != 0) protected_le = le;
        raw = transmit_protected_no_data(card, 0x00, 0xB0, p1, p2, protection, protected_le);
    } else {
        raw = card.send(0x00, 0xB0, p1, p2, {}, le);
    }
    r.set(raw);
    if (r.ok() || r.warning()) split_protected_response(protection, r.data, r.value, r.mac);
    return r;
}

UpdateBinaryResponse update_binary(Card& card, uint16_t offset, const Bytes& data,
                                   std::optional<uint8_t> short_file_id,
                                   const LineProtection& protection, bool use_alternate_ins) {
    uint8_t p1 = 0, p2 = 0;
    encode_file_address(offset, short_file_id, p1, p2);
    uint8_t ins = use_alternate_ins ? 0xD0 : 0xD6;
    UpdateBinaryResponse r;
    r.set(transmit_protected_data(card, 0x00, ins, p1, p2, data, protection));
    return r;
}

ReadRecordResponse read_record(Card& card, uint8_t p1, uint8_t short_file_id,
                               RecordReadMode mode, uint8_t le, const LineProtection& protection) {
    if (short_file_id > 31) throw std::invalid_argument("short file id must be 0..31");
    uint8_t p2 = static_cast<uint8_t>(((short_file_id & 0x1F) << 3) | static_cast<uint8_t>(mode));
    ReadRecordResponse r;
    ApduResponse raw;
    if (protection.enabled) {
        raw = transmit_protected_no_data(card, 0x00, 0xB2, p1, p2, protection, le);
    } else {
        raw = card.send(0x00, 0xB2, p1, p2, {}, le);
    }
    r.set(raw);
    if (r.ok() || r.warning()) split_protected_response(protection, r.data, r.record, r.mac);
    return r;
}

UpdateRecordResponse update_record(Card& card, uint8_t p1, uint8_t short_file_id,
                                   RecordSearchMode mode, const Bytes& data,
                                   const LineProtection& protection, bool use_alternate_ins) {
    if (short_file_id > 31) throw std::invalid_argument("short file id must be 0..31");
    uint8_t p2 = static_cast<uint8_t>(((short_file_id & 0x1F) << 3) | static_cast<uint8_t>(mode));
    uint8_t ins = use_alternate_ins ? 0xD2 : 0xDC;
    UpdateRecordResponse r;
    r.set(transmit_protected_data(card, 0x00, ins, p1, p2, data, protection));
    return r;
}

AppendRecordResponse append_record(Card& card, const Bytes& data, uint8_t short_file_id,
                                   const LineProtection& protection) {
    if (short_file_id > 31) throw std::invalid_argument("short file id must be 0..31");
    uint8_t p2 = static_cast<uint8_t>(((short_file_id & 0x1F) << 3) | 0x04);
    AppendRecordResponse r;
    r.set(transmit_protected_data(card, 0x00, 0xE2, 0x00, p2, data, protection));
    return r;
}

// ---------------------------------------------------------------------------
// 7.10 - 7.13
// ---------------------------------------------------------------------------

VerifyPinResponse verify_pin(Card& card, uint8_t key_id, const Bytes& pin,
                             const LineProtection& protection) {
    check_range(pin, 1, 8, "PIN");
    VerifyPinResponse r;
    r.set(transmit_protected_data(card, 0x00, 0x20, 0x00, key_id, pin, protection));
    return r;
}

EraseDfResponse erase_df(Card& card) {
    EraseDfResponse r;
    r.set(card.transmit(build_apdu_lc(0x80, 0x0E, 0x00, 0x00, {})));
    return r;
}

bool is_version_algorithm_key_type(uint8_t type) {
    switch (static_cast<uint8_t>(type & 0x3F)) {
        case 0x30:  // internal DES encrypt key
        case 0x31:  // internal DES decrypt key
        case 0x32:  // internal DES MAC key
        case 0x34:  // internal key
        case 0x35:  // reserved/internal
        case 0x3C:  // update overdraw key
        case 0x3D:  // unload key
        case 0x3E:  // purchase key
        case 0x3F:  // load key
            return true;
        default:
            return false;
    }
}

Bytes encode_key_record(const KeyRecord& record) {
    Bytes out;
    out.reserve(5 + record.key.size());
    out.push_back(record.type);
    out.push_back(record.usage_rights);
    out.push_back(record.change_rights);
    if (is_version_algorithm_key_type(record.type)) {
        out.push_back(record.key_version);
        out.push_back(record.algorithm_id);
    } else {
        out.push_back(record.next_state);
        out.push_back(record.error_counter);
    }
    out.insert(out.end(), record.key.begin(), record.key.end());
    return out;
}

WriteKeyResponse write_key(Card& card, bool add, uint8_t p1_or_key_type, uint8_t key_id,
                           const Bytes& data, const LineProtection& protection,
                           bool force_cla84) {
    if (data.empty()) throw std::invalid_argument("WRITE KEY data must not be empty");
    WriteKeyResponse r;
    uint8_t p1 = add ? 0x01 : p1_or_key_type;
    if (protection.enabled) {
        r.set(transmit_protected_data(card, 0x80, 0xD4, p1, key_id, data, protection));
    } else {
        r.set(card.send(force_cla84 ? 0x84 : 0x80, 0xD4, p1, key_id, data));
    }
    return r;
}

WriteKeyResponse add_key(Card& card, uint8_t key_id, const KeyRecord& record,
                         const LineProtection& protection) {
    return write_key(card, true, 0x01, key_id, encode_key_record(record), protection);
}

WriteKeyResponse update_key(Card& card, uint8_t key_id, const KeyRecord& record,
                            const LineProtection& protection) {
    uint8_t p1 = static_cast<uint8_t>(record.type & 0x3F);
    return write_key(card, false, p1, key_id, encode_key_record(record), protection);
}

Bytes make_df_control(uint16_t space, uint8_t create_perm, uint8_t erase_perm, uint8_t app_file_id,
                      const Bytes& name, uint8_t protection_flags, uint16_t reserved) {
    if (name.size() < 5 || name.size() > 16) {
        throw std::invalid_argument("DF name must be 5..16 bytes");
    }
    Bytes out;
    out.reserve(8 + name.size());
    out.push_back(static_cast<uint8_t>(static_cast<uint8_t>(FileType::DF) | protection_flags));
    out.push_back(static_cast<uint8_t>(space >> 8));
    out.push_back(static_cast<uint8_t>(space & 0xFF));
    out.push_back(create_perm);
    out.push_back(erase_perm);
    out.push_back(app_file_id);
    out.push_back(static_cast<uint8_t>(reserved >> 8));
    out.push_back(static_cast<uint8_t>(reserved & 0xFF));
    out.insert(out.end(), name.begin(), name.end());
    return out;
}

Bytes make_binary_control(uint16_t space, uint8_t read_perm, uint8_t write_perm,
                          uint8_t protection_flags, uint8_t reserved_last) {
    return {static_cast<uint8_t>(static_cast<uint8_t>(FileType::Binary) | protection_flags),
            static_cast<uint8_t>(space >> 8),
            static_cast<uint8_t>(space & 0xFF),
            read_perm,
            write_perm,
            0xFF,
            reserved_last};
}

Bytes make_record_control(FileType type, uint8_t record_count, uint8_t record_length,
                          uint8_t read_perm, uint8_t write_perm, uint8_t protection_flags,
                          uint8_t reserved_last) {
    if (type != FileType::FixedRecord && type != FileType::VariableRecord &&
        type != FileType::CyclicRecord) {
        throw std::invalid_argument("record control type must be FixedRecord/VariableRecord/CyclicRecord");
    }
    return {static_cast<uint8_t>(static_cast<uint8_t>(type) | protection_flags),
            record_count,
            record_length,
            read_perm,
            write_perm,
            0xFF,
            reserved_last};
}

Bytes make_wallet_control(uint8_t usage_perm, uint8_t txn_record_sfi) {
    return {static_cast<uint8_t>(FileType::Wallet), 0x02, 0x08, usage_perm, 0x00, 0xFF,
            txn_record_sfi};
}

Bytes make_key_file_control(uint16_t space, uint8_t df_short_id, uint8_t add_perm) {
    return {static_cast<uint8_t>(FileType::KeyFile),
            static_cast<uint8_t>(space >> 8),
            static_cast<uint8_t>(space & 0xFF),
            df_short_id,
            add_perm,
            0xFF,
            0xFF};
}

CreateFileResponse create_file(Card& card, uint16_t fid, const Bytes& control_info) {
    CreateFileResponse r;
    r.set(card.send(0x80, 0xE0, static_cast<uint8_t>(fid >> 8),
                    static_cast<uint8_t>(fid & 0xFF), control_info));
    return r;
}

CreateFileResponse create_df(Card& card, uint16_t fid, uint16_t space, uint8_t create_perm,
                             uint8_t erase_perm, uint8_t app_file_id, const Bytes& name,
                             uint8_t protection_flags) {
    return create_file(card, fid,
                       make_df_control(space, create_perm, erase_perm, app_file_id, name,
                                       protection_flags));
}

CreateFileResponse create_binary_file(Card& card, uint16_t fid, uint16_t space,
                                      uint8_t read_perm, uint8_t write_perm,
                                      uint8_t protection_flags, uint8_t reserved_last) {
    return create_file(card, fid,
                       make_binary_control(space, read_perm, write_perm, protection_flags,
                                           reserved_last));
}

CreateFileResponse create_record_file(Card& card, uint16_t fid, FileType type,
                                      uint8_t record_count, uint8_t record_length,
                                      uint8_t read_perm, uint8_t write_perm,
                                      uint8_t protection_flags, uint8_t reserved_last) {
    return create_file(card, fid,
                       make_record_control(type, record_count, record_length, read_perm,
                                           write_perm, protection_flags, reserved_last));
}

CreateFileResponse create_wallet_file(Card& card, uint16_t fid, uint8_t usage_perm,
                                      uint8_t txn_record_sfi) {
    return create_file(card, fid, make_wallet_control(usage_perm, txn_record_sfi));
}

CreateFileResponse create_key_file(Card& card, uint16_t fid, uint16_t space,
                                   uint8_t df_short_id, uint8_t add_perm) {
    return create_file(card, fid, make_key_file_control(space, df_short_id, add_perm));
}

// ---------------------------------------------------------------------------
// 8.1 - 8.6
// ---------------------------------------------------------------------------

CardBlockResponse card_block(Card& card, const Bytes& mac) {
    check_len(mac, 4, "MAC");
    CardBlockResponse r;
    r.set(card.send(0x84, 0x16, 0x00, 0x00, mac));
    return r;
}

CardBlockResponse card_block_auto(Card& card, const Bytes& line_key, const Bytes& challenge) {
    CardBlockResponse r;
    r.set(send_mac_only(card, 0x84, 0x16, 0x00, 0x00, line_key, challenge));
    return r;
}

ApplicationUnblockResponse application_unblock(Card& card, const Bytes& mac) {
    check_len(mac, 4, "MAC");
    ApplicationUnblockResponse r;
    r.set(card.send(0x84, 0x18, 0x00, 0x00, mac));
    return r;
}

ApplicationUnblockResponse application_unblock_auto(Card& card, const Bytes& line_key,
                                                    const Bytes& challenge) {
    ApplicationUnblockResponse r;
    r.set(send_mac_only(card, 0x84, 0x18, 0x00, 0x00, line_key, challenge));
    return r;
}

ApplicationBlockResponse application_block(Card& card, bool permanent, const Bytes& mac) {
    check_len(mac, 4, "MAC");
    ApplicationBlockResponse r;
    r.set(card.send(0x84, 0x1E, 0x00, permanent ? 0x01 : 0x00, mac));
    return r;
}

ApplicationBlockResponse application_block_auto(Card& card, bool permanent,
                                                const Bytes& line_key, const Bytes& challenge) {
    ApplicationBlockResponse r;
    r.set(send_mac_only(card, 0x84, 0x1E, 0x00, permanent ? 0x01 : 0x00, line_key, challenge));
    return r;
}

PinUnblockResponse pin_unblock(Card& card, uint8_t key_id, const Bytes& encrypted_pin,
                               const Bytes& mac) {
    check_len(mac, 4, "MAC");
    if (encrypted_pin.empty() || encrypted_pin.size() % 8 != 0) {
        throw std::invalid_argument("encrypted PIN must be one or two 8-byte blocks");
    }
    Bytes data = encrypted_pin;
    data.insert(data.end(), mac.begin(), mac.end());
    PinUnblockResponse r;
    r.set(card.send(0x84, 0x24, key_id, 0x00, data));
    return r;
}

PinUnblockResponse pin_unblock_auto(Card& card, uint8_t key_id, const Bytes& new_pin,
                                    const Bytes& line_key, const Bytes& challenge) {
    if (new_pin.empty() || new_pin.size() > 8) {
        throw std::invalid_argument("new PIN length must be 1..8 bytes");
    }
    if ((line_key.size() != 8 && line_key.size() != 16 && line_key.size() != 24) ||
        challenge.size() < 4) {
        throw std::invalid_argument("auto PIN unblock requires a DES key and GET CHALLENGE response");
    }
    Bytes encrypted_pin = pboc_encrypt_data(line_key, new_pin);
    uint8_t lc = static_cast<uint8_t>(encrypted_pin.size() + 4);
    Bytes mac = command_mac(line_key, 0x84, 0x24, key_id, 0x00, lc, encrypted_pin, challenge);
    Bytes data = encrypted_pin;
    data.insert(data.end(), mac.begin(), mac.end());
    PinUnblockResponse r;
    r.set(card.send(0x84, 0x24, key_id, 0x00, data));
    return r;
}

ReloadPinResponse reload_pin(Card& card, uint8_t key_id, const Bytes& new_pin,
                             const Bytes& mac) {
    check_range(new_pin, 2, 6, "new PIN");
    check_len(mac, 4, "MAC");
    Bytes data = new_pin;
    data.insert(data.end(), mac.begin(), mac.end());
    ReloadPinResponse r;
    r.set(card.send(0x80, 0x5E, 0x00, key_id, data));
    return r;
}

ReloadPinResponse reload_pin_auto(Card& card, uint8_t key_id, const Bytes& new_pin,
                                  const Bytes& reload_key) {
    Bytes mac = reload_pin_mac(reload_key, new_pin);
    return reload_pin(card, key_id, new_pin, mac);
}

ChangePinResponse change_pin(Card& card, uint8_t key_id, const Bytes& old_pin,
                             const Bytes& new_pin, const LineProtection& protection,
                             bool force_cla84) {
    check_range(old_pin, 1, 8, "old PIN");
    check_range(new_pin, 1, 8, "new PIN");
    Bytes data = old_pin;
    data.push_back(0xFF);
    data.insert(data.end(), new_pin.begin(), new_pin.end());
    ChangePinResponse r;
    if (protection.enabled) {
        r.set(transmit_protected_data(card, 0x80, 0x5E, 0x01, key_id, data, protection));
    } else {
        r.set(card.send(force_cla84 ? 0x84 : 0x80, 0x5E, 0x01, key_id, data));
    }
    return r;
}

// ---------------------------------------------------------------------------
// 8.7 Load
// ---------------------------------------------------------------------------

InitializeForLoadResponse initialize_for_load(Card& card, WalletType wallet, uint8_t key_id,
                                              uint32_t amount, const Bytes& terminal_id) {
    check_len(terminal_id, 6, "terminal ID");
    Bytes data;
    data.push_back(key_id);
    Bytes amt = be32(amount);
    data.insert(data.end(), amt.begin(), amt.end());
    data.insert(data.end(), terminal_id.begin(), terminal_id.end());
    InitializeForLoadResponse r;
    r.set(card.send(0x80, 0x50, 0x00, static_cast<uint8_t>(wallet), data, 0x10));
    if (r.ok()) parse_load_init(r);
    return r;
}

CreditForLoadResponse credit_for_load(Card& card, const Bytes& host_date,
                                      const Bytes& host_time, const Bytes& mac2) {
    check_len(host_date, 4, "host date");
    check_len(host_time, 3, "host time");
    check_len(mac2, 4, "MAC2");
    Bytes data = host_date;
    data.insert(data.end(), host_time.begin(), host_time.end());
    data.insert(data.end(), mac2.begin(), mac2.end());
    CreditForLoadResponse r;
    r.set(card.send(0x80, 0x52, 0x00, 0x00, data, 0x04));
    if (r.data.size() >= 4) r.tac.assign(r.data.begin(), r.data.begin() + 4);
    return r;
}

// ---------------------------------------------------------------------------
// 8.8 - 8.9 Purchase
// ---------------------------------------------------------------------------

InitializeForPurchaseResponse initialize_for_purchase(Card& card, WalletType wallet,
                                                      uint8_t key_id, uint32_t amount,
                                                      const Bytes& terminal_id) {
    check_len(terminal_id, 6, "terminal ID");
    Bytes data;
    data.push_back(key_id);
    Bytes amt = be32(amount);
    data.insert(data.end(), amt.begin(), amt.end());
    data.insert(data.end(), terminal_id.begin(), terminal_id.end());
    InitializeForPurchaseResponse r;
    r.set(card.send(0x80, 0x50, 0x01, static_cast<uint8_t>(wallet), data, 0x0F));
    if (r.ok()) parse_purchase_init(r);
    return r;
}

DebitResponse debit_for_purchase(Card& card, uint32_t terminal_txn_seq, const Bytes& date,
                                 const Bytes& time, const Bytes& mac1) {
    check_len(date, 4, "terminal date");
    check_len(time, 3, "terminal time");
    check_len(mac1, 4, "MAC1");
    Bytes data = be32(terminal_txn_seq);
    data.insert(data.end(), date.begin(), date.end());
    data.insert(data.end(), time.begin(), time.end());
    data.insert(data.end(), mac1.begin(), mac1.end());
    DebitResponse r;
    r.set(card.send(0x80, 0x54, 0x01, 0x00, data, 0x08));
    if (r.ok()) parse_debit(r);
    return r;
}

InitializeForPurchaseResponse initialize_for_capp_purchase(Card& card, uint8_t key_id,
                                                           uint32_t amount,
                                                           const Bytes& terminal_id) {
    check_len(terminal_id, 6, "terminal ID");
    Bytes data;
    data.push_back(key_id);
    Bytes amt = be32(amount);
    data.insert(data.end(), amt.begin(), amt.end());
    data.insert(data.end(), terminal_id.begin(), terminal_id.end());
    InitializeForPurchaseResponse r;
    r.set(card.send(0x80, 0x50, 0x03, 0x02, data, 0x0F));
    if (r.ok()) parse_purchase_init(r);
    return r;
}

UpdateCappDataCacheResponse update_capp_data_cache(Card& card, uint8_t p1, uint8_t short_file_id,
                                                   CappRecordMode mode, const Bytes& data,
                                                   const LineProtection& protection) {
    if (short_file_id > 31) throw std::invalid_argument("short file id must be 0..31");
    uint8_t p2 = static_cast<uint8_t>(((short_file_id & 0x1F) << 3) | static_cast<uint8_t>(mode));
    UpdateCappDataCacheResponse r;
    r.set(transmit_protected_data(card, 0x80, 0xDC, p1, p2, data, protection));
    return r;
}

DebitResponse debit_for_capp_purchase(Card& card, uint32_t terminal_txn_seq, const Bytes& date,
                                      const Bytes& time, const Bytes& mac1) {
    check_len(date, 4, "terminal date");
    check_len(time, 3, "terminal time");
    check_len(mac1, 4, "MAC1");
    Bytes data = be32(terminal_txn_seq);
    data.insert(data.end(), date.begin(), date.end());
    data.insert(data.end(), time.begin(), time.end());
    data.insert(data.end(), mac1.begin(), mac1.end());
    DebitResponse r;
    r.set(card.send(0x80, 0x54, 0x01, 0x00, data, 0x08));
    if (r.ok()) parse_debit(r);
    return r;
}

// ---------------------------------------------------------------------------
// 8.10 - 8.14
// ---------------------------------------------------------------------------

InitializeForUnloadResponse initialize_for_unload(Card& card, uint8_t key_id, uint32_t amount,
                                                  const Bytes& terminal_id, WalletType wallet) {
    check_len(terminal_id, 6, "terminal ID");
    Bytes data;
    data.push_back(key_id);
    Bytes amt = be32(amount);
    data.insert(data.end(), amt.begin(), amt.end());
    data.insert(data.end(), terminal_id.begin(), terminal_id.end());
    InitializeForUnloadResponse r;
    r.set(card.send(0x80, 0x50, 0x05, static_cast<uint8_t>(wallet), data, 0x10));
    if (r.ok()) parse_unload_init(r);
    return r;
}

CreditForUnloadResponse credit_for_unload(Card& card, const Bytes& host_date,
                                          const Bytes& host_time, const Bytes& mac2) {
    check_len(host_date, 4, "host date");
    check_len(host_time, 3, "host time");
    check_len(mac2, 4, "MAC2");
    Bytes data = host_date;
    data.insert(data.end(), host_time.begin(), host_time.end());
    data.insert(data.end(), mac2.begin(), mac2.end());
    CreditForUnloadResponse r;
    r.set(card.send(0x80, 0x54, 0x03, 0x00, data, 0x04));
    if (r.data.size() >= 4) r.mac3.assign(r.data.begin(), r.data.begin() + 4);
    return r;
}

InitializeForCashWithdrawResponse initialize_for_cash_withdraw(Card& card, uint8_t key_id,
                                                              uint32_t amount,
                                                              const Bytes& terminal_id) {
    check_len(terminal_id, 6, "terminal ID");
    Bytes data;
    data.push_back(key_id);
    Bytes amt = be32(amount);
    data.insert(data.end(), amt.begin(), amt.end());
    data.insert(data.end(), terminal_id.begin(), terminal_id.end());
    InitializeForCashWithdrawResponse r;
    r.set(card.send(0x80, 0x50, 0x02, 0x01, data, 0x0F));
    if (r.ok()) parse_cash_init(r);
    return r;
}

DebitResponse debit_for_cash_withdraw(Card& card, uint32_t terminal_txn_seq, const Bytes& date,
                                      const Bytes& time, const Bytes& mac1) {
    check_len(date, 4, "terminal date");
    check_len(time, 3, "terminal time");
    check_len(mac1, 4, "MAC1");
    Bytes data = be32(terminal_txn_seq);
    data.insert(data.end(), date.begin(), date.end());
    data.insert(data.end(), time.begin(), time.end());
    data.insert(data.end(), mac1.begin(), mac1.end());
    DebitResponse r;
    r.set(card.send(0x80, 0x54, 0x01, 0x00, data, 0x08));
    if (r.ok()) parse_debit(r);
    return r;
}

InitializeForUpdateResponse initialize_for_update(Card& card, uint8_t key_id,
                                                  const Bytes& terminal_id) {
    check_len(terminal_id, 6, "terminal ID");
    Bytes data;
    data.push_back(key_id);
    data.insert(data.end(), terminal_id.begin(), terminal_id.end());
    InitializeForUpdateResponse r;
    r.set(card.send(0x80, 0x50, 0x04, 0x01, data, 0x13));
    if (r.ok()) parse_update_init(r);
    return r;
}

UpdateOverdrawLimitResponse update_overdraw_limit(Card& card, uint32_t new_overdraft_limit,
                                                  const Bytes& date, const Bytes& time,
                                                  const Bytes& mac2) {
    check_len(date, 4, "date");
    check_len(time, 3, "time");
    check_len(mac2, 4, "MAC2");
    if (new_overdraft_limit > 0xFFFFFF) {
        throw std::invalid_argument("overdraft limit must fit in 3 bytes");
    }
    Bytes data = be24(new_overdraft_limit);
    data.insert(data.end(), date.begin(), date.end());
    data.insert(data.end(), time.begin(), time.end());
    data.insert(data.end(), mac2.begin(), mac2.end());
    UpdateOverdrawLimitResponse r;
    r.set(card.send(0x80, 0x58, 0x00, 0x00, data, 0x04));
    if (r.data.size() >= 4) r.tac.assign(r.data.begin(), r.data.begin() + 4);
    return r;
}

GetTransactionProveResponse get_transaction_prove(Card& card, uint8_t txn_type,
                                                  uint16_t txn_seq) {
    Bytes data = be16(txn_seq);
    GetTransactionProveResponse r;
    r.set(card.send(0x80, 0x5A, 0x00, txn_type, data, 0x08));
    if (r.data.size() >= 4) r.mac.assign(r.data.begin(), r.data.begin() + 4);
    if (r.data.size() >= 8) r.tac.assign(r.data.begin() + 4, r.data.begin() + 8);
    return r;
}

GetBalanceResponse get_balance(Card& card, WalletType wallet) {
    GetBalanceResponse r;
    r.set(card.send(0x80, 0x5C, 0x00, static_cast<uint8_t>(wallet), {}, 0x04));
    if (r.ok() && r.data.size() >= 4) {
        r.parsed = true;
        r.balance_bytes.assign(r.data.begin(), r.data.begin() + 4);
        r.balance = read_be32(r.data.data());
    }
    return r;
}

// ---------------------------------------------------------------------------
// 9 Fuel card
// ---------------------------------------------------------------------------

InitializeForGreyLockResponse initialize_for_grey_lock(Card& card, WalletType wallet,
                                                       uint8_t key_id,
                                                       const Bytes& terminal_id) {
    check_len(terminal_id, 6, "terminal ID");
    Bytes data;
    data.push_back(key_id);
    data.insert(data.end(), terminal_id.begin(), terminal_id.end());
    InitializeForGreyLockResponse r;
    r.set(card.send(0xE0, 0x7A, 0x08, static_cast<uint8_t>(wallet), data, 0x0F));
    if (r.ok()) parse_grey_lock_init(r);
    return r;
}

GreyLockResponse grey_lock(Card& card, uint32_t terminal_txn_seq, const Bytes& terminal_random,
                           const Bytes& date, const Bytes& time, const Bytes& mac1, uint8_t le) {
    check_len(terminal_random, 4, "terminal random");
    check_len(date, 4, "date");
    check_len(time, 3, "time");
    check_len(mac1, 4, "MAC1");
    Bytes data = be32(terminal_txn_seq);
    data.insert(data.end(), terminal_random.begin(), terminal_random.end());
    data.insert(data.end(), date.begin(), date.end());
    data.insert(data.end(), time.begin(), time.end());
    data.insert(data.end(), mac1.begin(), mac1.end());
    // The manual's table prints Lc=0B, but the listed data fields total 19 (0x13) bytes.
    GreyLockResponse r;
    r.set(card.send(0xE0, 0x7C, 0x08, 0x00, data, le));
    if (r.ok()) parse_grey_response(r);
    return r;
}

DebitForUnlockResponse debit_for_unlock(Card& card, WalletType wallet, uint32_t amount,
                                        uint16_t offline_txn_seq, const Bytes& terminal_id,
                                        uint32_t terminal_txn_seq, const Bytes& date,
                                        const Bytes& time, const Bytes& gmac) {
    check_len(terminal_id, 6, "terminal ID");
    check_len(date, 4, "date");
    check_len(time, 3, "time");
    check_len(gmac, 4, "GMAC");
    Bytes data = be32(amount);
    Bytes seq = be16(offline_txn_seq);
    data.insert(data.end(), seq.begin(), seq.end());
    data.insert(data.end(), terminal_id.begin(), terminal_id.end());
    Bytes tseq = be32(terminal_txn_seq);
    data.insert(data.end(), tseq.begin(), tseq.end());
    data.insert(data.end(), date.begin(), date.end());
    data.insert(data.end(), time.begin(), time.end());
    data.insert(data.end(), gmac.begin(), gmac.end());
    DebitForUnlockResponse r;
    r.set(card.send(0xE0, 0x7E, 0x08, static_cast<uint8_t>(wallet), data, 0x04));
    if (r.data.size() >= 4) r.tac.assign(r.data.begin(), r.data.begin() + 4);
    return r;
}

InitializeForGreyUnlockResponse initialize_for_grey_unlock(Card& card, WalletType wallet,
                                                           uint8_t key_id,
                                                           const Bytes& terminal_id) {
    check_len(terminal_id, 6, "terminal ID");
    Bytes data;
    data.push_back(key_id);
    data.insert(data.end(), terminal_id.begin(), terminal_id.end());
    InitializeForGreyUnlockResponse r;
    r.set(card.send(0xE0, 0x7A, 0x09, static_cast<uint8_t>(wallet), data, 0x12));
    if (r.ok()) parse_grey_unlock_init(r);
    return r;
}

GreyUnlockResponse grey_unlock(Card& card, uint32_t amount, const Bytes& date,
                               const Bytes& time, const Bytes& mac2, uint8_t le) {
    check_len(date, 4, "date");
    check_len(time, 3, "time");
    check_len(mac2, 4, "MAC2");
    Bytes data = be32(amount);
    data.insert(data.end(), date.begin(), date.end());
    data.insert(data.end(), time.begin(), time.end());
    data.insert(data.end(), mac2.begin(), mac2.end());
    GreyUnlockResponse r;
    r.set(card.send(0xE0, 0x7C, 0x09, 0x00, data, le));
    if (r.ok()) parse_grey_unlock_response(r);
    return r;
}

// ---------------------------------------------------------------------------
// Table 1.1 commands without detailed sections
// ---------------------------------------------------------------------------

GetResponseResponse get_response(Card& card, uint8_t le) {
    GetResponseResponse r;
    r.set(card.send(0x00, 0xC0, 0x00, 0x00, {}, le));
    return r;
}

UnblockResponse unblock(Card& card, uint8_t p1, uint8_t p2, const Bytes& data,
                        std::optional<uint8_t> le) {
    UnblockResponse r;
    r.set(card.send(0x80, 0x2C, p1, p2, data, le));
    return r;
}

PullResponse pull(Card& card, uint8_t p1, uint8_t p2, const Bytes& data,
                  std::optional<uint8_t> le) {
    PullResponse r;
    r.set(card.send(0x80, 0x30, p1, p2, data, le));
    return r;
}

ChargeResponse charge(Card& card, uint8_t p1, uint8_t p2, const Bytes& data,
                      std::optional<uint8_t> le) {
    ChargeResponse r;
    r.set(card.send(0x80, 0x32, p1, p2, data, le));
    return r;
}

}  // namespace fmcos
