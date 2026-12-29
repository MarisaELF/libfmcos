#pragma once

#include "fmcos/crypto.hpp"
#include "fmcos/transport.hpp"
#include "fmcos/types.hpp"

#include <optional>
#include <string_view>

namespace fmcos {

// ---------------------------------------------------------------------------
// Common command options
// ---------------------------------------------------------------------------

/** Line protection (secure messaging) parameters for one command. */
struct LineProtection {
    bool enabled = false;
    /** Encrypt the data field before MACing (only meaningful when enabled). */
    bool encrypt = false;
    /** Line protection key (8/16/24 bytes). */
    Bytes key;
    /** 4-byte response previously returned by GET CHALLENGE. */
    Bytes challenge;
};

enum class WalletType : uint8_t {
    ED = 0x01,  // electronic deposit / 电子存折
    EP = 0x02,  // electronic purse / 电子钱包
};

// ---------------------------------------------------------------------------
// 7.1 - 7.3 Security commands
// ---------------------------------------------------------------------------

struct ExternalAuthenticateResponse : CommandResponse {};
struct GetChallengeResponse : CommandResponse {
    Bytes random;
};

enum class InternalAuthMode : uint8_t {
    Encrypt = 0x00,
    Decrypt = 0x01,
    Mac = 0x02,
};

struct InternalAuthenticateResponse : CommandResponse {
    InternalAuthMode mode = InternalAuthMode::Encrypt;
    uint8_t key_id = 0;
    Bytes result;
};

// ---------------------------------------------------------------------------
// 7.4 SELECT
// ---------------------------------------------------------------------------

struct SelectResponse : CommandResponse {
    Bytes fci;                 // whole FCI TLV bytes (same as data when present)
    Bytes df_name;             // tag 84
    std::optional<uint8_t> dir_sfi;  // tag 88 inside A5
    std::vector<Tlv> tlvs;     // parsed FCI tree
    bool has_fci = false;
};

// ---------------------------------------------------------------------------
// 7.5 - 7.9 File data commands
// ---------------------------------------------------------------------------

struct ReadBinaryResponse : CommandResponse {
    Bytes value;   // decrypted/plain value (MAC removed when line protection is on)
    Bytes mac;     // 4-byte response MAC when line protection is on
};

struct UpdateBinaryResponse : CommandResponse {};

enum class RecordReadMode : uint8_t {
    ByTag = 0x00,           // P1 is record tag; P2 low bits = 000
    ByRecordNumber = 0x04,  // P1 is record number; P2 low bits = 100
};

struct ReadRecordResponse : CommandResponse {
    Bytes record;
    Bytes mac;
};

enum class RecordSearchMode : uint8_t {
    First = 0x00,         // first occurrence of P1
    Last = 0x01,          // last occurrence of P1
    Next = 0x02,          // next occurrence of P1
    Previous = 0x03,      // previous occurrence of P1
    RecordNumber = 0x04,  // P1 is a record number
};

struct UpdateRecordResponse : CommandResponse {};
struct AppendRecordResponse : CommandResponse {};

// ---------------------------------------------------------------------------
// 7.10 - 7.13 PIN, ERASE, KEY, CREATE
// ---------------------------------------------------------------------------

struct VerifyPinResponse : CommandResponse {};

struct EraseDfResponse : CommandResponse {};

/**
 * Decoded WRITE KEY record (manual 7.12.3).
 *
 * The payload after type/usage/change depends on the key type:
 * - 30/31/32/34/35/3C/3D/3E/3F (CASE1 symmetric keys):
 *   key_version, algorithm_id, key
 * - 39/3A/36/37/38 (auth/PIN/line/unlock/reload keys):
 *   next_state, error_counter, key
 */
struct KeyRecord {
    uint8_t type = 0x39;          // byte 0: key type (may set 0x40/0x80 protection bits)
    uint8_t usage_rights = 0xF0;  // byte 1
    uint8_t change_rights = 0xFF; // byte 2
    uint8_t next_state = 0xFF;    // byte 3 for non-CASE1 keys: post-auth security state
    uint8_t error_counter = 0x33; // byte 4 for non-CASE1 keys: max << 4 | remaining
    uint8_t key_version = 0x01;   // byte 3 for CASE1 keys: key version number
    uint8_t algorithm_id = 0x01;  // byte 4 for CASE1 keys: algorithm identifier
    Bytes key;                    // remaining bytes
};

/** True for manual CASE1 key types that encode version/algorithm instead of state/counter. */
bool is_version_algorithm_key_type(uint8_t type);

Bytes encode_key_record(const KeyRecord& record);

struct WriteKeyResponse : CommandResponse {};

enum class FileType : uint8_t {
    DF = 0x38,
    Binary = 0x28,
    FixedRecord = 0x2A,
    VariableRecord = 0x2C,
    CyclicRecord = 0x2E,
    Wallet = 0x2F,
    KeyFile = 0x3F,
};

/** Bit flags OR'ed into the file type byte when creating protected files. */
constexpr uint8_t FILE_FLAG_LINE_MAC = 0x80;
constexpr uint8_t FILE_FLAG_LINE_ENCRYPT = 0x40;

Bytes make_df_control(uint16_t space, uint8_t create_perm, uint8_t erase_perm, uint8_t app_file_id,
                      const Bytes& name, uint8_t protection_flags = 0,
                      uint16_t reserved = 0xFFFF);
Bytes make_binary_control(uint16_t space, uint8_t read_perm, uint8_t write_perm,
                          uint8_t protection_flags = 0, uint8_t reserved_last = 0xFF);
Bytes make_record_control(FileType type, uint8_t record_count, uint8_t record_length,
                          uint8_t read_perm, uint8_t write_perm, uint8_t protection_flags = 0,
                          uint8_t reserved_last = 0xFF);
Bytes make_wallet_control(uint8_t usage_perm, uint8_t txn_record_sfi = 0x01);
Bytes make_key_file_control(uint16_t space, uint8_t df_short_id, uint8_t add_perm);

struct CreateFileResponse : CommandResponse {};

// ---------------------------------------------------------------------------
// 8.1 - 8.6 Card / application / PIN management
// ---------------------------------------------------------------------------

struct CardBlockResponse : CommandResponse {};
struct ApplicationUnblockResponse : CommandResponse {};
struct ApplicationBlockResponse : CommandResponse {};
struct PinUnblockResponse : CommandResponse {};
struct ReloadPinResponse : CommandResponse {};
struct ChangePinResponse : CommandResponse {};

// ---------------------------------------------------------------------------
// 8.7 - 8.14 PBOC transactions
// ---------------------------------------------------------------------------

struct InitializeForLoadResponse : CommandResponse {
    bool parsed = false;
    uint32_t old_balance = 0;
    uint16_t online_txn_seq = 0;
    uint8_t key_version = 0;
    uint8_t algorithm_id = 0;
    Bytes random;
    Bytes mac1;
};

struct CreditForLoadResponse : CommandResponse {
    Bytes tac;
};

struct InitializeForPurchaseResponse : CommandResponse {
    bool parsed = false;
    uint32_t old_balance = 0;
    uint16_t offline_txn_seq = 0;
    uint32_t overdraft_limit = 0;
    uint8_t key_version = 0;
    uint8_t algorithm_id = 0;
    Bytes random;
};

struct DebitResponse : CommandResponse {
    Bytes tac;
    Bytes mac2;
};

enum class CappRecordMode : uint8_t {
    FirstByIdentifier = 0x00,
    ByRecordNumber = 0x04,
};

struct UpdateCappDataCacheResponse : CommandResponse {};

struct InitializeForUnloadResponse : CommandResponse {
    bool parsed = false;
    uint32_t old_balance = 0;
    uint16_t online_txn_seq = 0;
    uint8_t key_version = 0;
    uint8_t algorithm_id = 0;
    Bytes random;
    Bytes mac1;
};

struct CreditForUnloadResponse : CommandResponse {
    Bytes mac3;
};

struct InitializeForCashWithdrawResponse : CommandResponse {
    bool parsed = false;
    uint32_t old_balance = 0;
    uint16_t offline_txn_seq = 0;
    uint32_t overdraft_limit = 0;
    uint8_t key_version = 0;
    uint8_t algorithm_id = 0;
    Bytes random;
};

struct InitializeForUpdateResponse : CommandResponse {
    bool parsed = false;
    uint32_t old_balance = 0;
    uint16_t online_txn_seq = 0;
    uint32_t old_overdraft_limit = 0;
    uint8_t key_version = 0;
    uint8_t algorithm_id = 0;
    Bytes random;
    Bytes mac1;
};

struct UpdateOverdrawLimitResponse : CommandResponse {
    Bytes tac;
};

struct GetTransactionProveResponse : CommandResponse {
    Bytes mac;
    Bytes tac;
};

struct GetBalanceResponse : CommandResponse {
    bool parsed = false;
    uint32_t balance = 0;
    Bytes balance_bytes;
};

// ---------------------------------------------------------------------------
// 9 Fuel-card (grey lock) commands
// ---------------------------------------------------------------------------

struct InitializeForGreyLockResponse : CommandResponse {
    bool parsed = false;
    uint32_t old_balance = 0;
    uint16_t online_txn_seq = 0;
    uint32_t overdraft_limit = 0;
    uint8_t key_version = 0;
    uint8_t algorithm_id = 0;
    Bytes random;
};

struct GreyLockResponse : CommandResponse {
    Bytes gtac;
    Bytes mac2;
};

struct DebitForUnlockResponse : CommandResponse {
    Bytes tac;
};

struct InitializeForGreyUnlockResponse : CommandResponse {
    bool parsed = false;
    uint32_t balance = 0;
    uint16_t offline_txn_seq = 0;
    uint16_t online_txn_seq = 0;
    uint8_t key_version = 0;
    uint8_t algorithm_id = 0;
    Bytes random;
    Bytes mac1;
};

struct GreyUnlockResponse : CommandResponse {
    Bytes gtac;
    Bytes mac2;
};

// ---------------------------------------------------------------------------
// Commands listed in table 1.1 without detailed sections
// ---------------------------------------------------------------------------

struct GetResponseResponse : CommandResponse {};
struct UnblockResponse : CommandResponse {};
struct PullResponse : CommandResponse {};
struct ChargeResponse : CommandResponse {};

// ===========================================================================
// Command API functions
// ===========================================================================

// 7.1 EXTERNAL AUTHENTICATE
ExternalAuthenticateResponse external_authenticate(Card& card, uint8_t key_id,
                                                   const Bytes& encrypted_random);

// 7.2 GET CHALLENGE
GetChallengeResponse get_challenge(Card& card, uint8_t le = 0x04);

// 7.3 INTERNAL AUTHENTICATE
InternalAuthenticateResponse internal_authenticate(Card& card, InternalAuthMode mode,
                                                   uint8_t key_id, const Bytes& data);

// 7.4 SELECT
SelectResponse select(Card& card, uint8_t p1, const Bytes& data);
SelectResponse select_file_id(Card& card, uint16_t fid);
SelectResponse select_by_name(Card& card, const Bytes& name);
SelectResponse select_by_name(Card& card, std::string_view name);
SelectResponse select_mf(Card& card);

// 7.5 READ BINARY / UPDATE BINARY
ReadBinaryResponse read_binary(Card& card, uint16_t offset, uint8_t le = 0,
                               std::optional<uint8_t> short_file_id = std::nullopt,
                               const LineProtection& protection = {});
UpdateBinaryResponse update_binary(Card& card, uint16_t offset, const Bytes& data,
                                   std::optional<uint8_t> short_file_id = std::nullopt,
                                   const LineProtection& protection = {},
                                   bool use_alternate_ins = false);

// 7.6 READ RECORD
ReadRecordResponse read_record(Card& card, uint8_t p1, uint8_t short_file_id = 0,
                               RecordReadMode mode = RecordReadMode::ByRecordNumber,
                               uint8_t le = 0, const LineProtection& protection = {});

// 7.7 UPDATE RECORD (documented INS=DC; alternate INS=D2 is available)
UpdateRecordResponse update_record(Card& card, uint8_t p1, uint8_t short_file_id,
                                   RecordSearchMode mode, const Bytes& data,
                                   const LineProtection& protection = {},
                                   bool use_alternate_ins = false);

// 7.8 APPEND RECORD
AppendRecordResponse append_record(Card& card, const Bytes& data, uint8_t short_file_id = 0,
                                   const LineProtection& protection = {});

// 7.10 VERIFY PIN
VerifyPinResponse verify_pin(Card& card, uint8_t key_id, const Bytes& pin,
                             const LineProtection& protection = {});

// 7.11 ERASE DF
EraseDfResponse erase_df(Card& card);

// 7.12 WRITE KEY
WriteKeyResponse write_key(Card& card, bool add, uint8_t p1_or_key_type, uint8_t key_id,
                           const Bytes& data, const LineProtection& protection = {},
                           bool force_cla84 = false);
WriteKeyResponse add_key(Card& card, uint8_t key_id, const KeyRecord& record,
                         const LineProtection& protection = {});
WriteKeyResponse update_key(Card& card, uint8_t key_id, const KeyRecord& record,
                            const LineProtection& protection = {});

// 7.13 CREATE FILE
CreateFileResponse create_file(Card& card, uint16_t fid, const Bytes& control_info);
CreateFileResponse create_df(Card& card, uint16_t fid, uint16_t space, uint8_t create_perm,
                             uint8_t erase_perm, uint8_t app_file_id, const Bytes& name,
                             uint8_t protection_flags = 0);
CreateFileResponse create_binary_file(Card& card, uint16_t fid, uint16_t space,
                                      uint8_t read_perm, uint8_t write_perm,
                                      uint8_t protection_flags = 0,
                                      uint8_t reserved_last = 0xFF);
CreateFileResponse create_record_file(Card& card, uint16_t fid, FileType type,
                                      uint8_t record_count, uint8_t record_length,
                                      uint8_t read_perm, uint8_t write_perm,
                                      uint8_t protection_flags = 0,
                                      uint8_t reserved_last = 0xFF);
CreateFileResponse create_wallet_file(Card& card, uint16_t fid, uint8_t usage_perm,
                                      uint8_t txn_record_sfi = 0x01);
CreateFileResponse create_key_file(Card& card, uint16_t fid, uint16_t space,
                                   uint8_t df_short_id, uint8_t add_perm);

// 8.1 CARD BLOCK
CardBlockResponse card_block(Card& card, const Bytes& mac);
CardBlockResponse card_block_auto(Card& card, const Bytes& line_key, const Bytes& challenge);

// 8.2 APPLICATION UNBLOCK
ApplicationUnblockResponse application_unblock(Card& card, const Bytes& mac);
ApplicationUnblockResponse application_unblock_auto(Card& card, const Bytes& line_key,
                                                    const Bytes& challenge);

// 8.3 APPLICATION BLOCK
ApplicationBlockResponse application_block(Card& card, bool permanent, const Bytes& mac);
ApplicationBlockResponse application_block_auto(Card& card, bool permanent,
                                                const Bytes& line_key, const Bytes& challenge);

// 8.4 PIN UNBLOCK
PinUnblockResponse pin_unblock(Card& card, uint8_t key_id, const Bytes& encrypted_pin,
                               const Bytes& mac);
PinUnblockResponse pin_unblock_auto(Card& card, uint8_t key_id, const Bytes& new_pin,
                                    const Bytes& line_key, const Bytes& challenge);

// 8.5 RELOAD PIN
ReloadPinResponse reload_pin(Card& card, uint8_t key_id, const Bytes& new_pin,
                             const Bytes& mac);
ReloadPinResponse reload_pin_auto(Card& card, uint8_t key_id, const Bytes& new_pin,
                                  const Bytes& reload_key);

// 8.6 CHANGE PIN
ChangePinResponse change_pin(Card& card, uint8_t key_id, const Bytes& old_pin,
                             const Bytes& new_pin, const LineProtection& protection = {},
                             bool force_cla84 = false);

// 8.7 Load
InitializeForLoadResponse initialize_for_load(Card& card, WalletType wallet, uint8_t key_id,
                                              uint32_t amount, const Bytes& terminal_id);
CreditForLoadResponse credit_for_load(Card& card, const Bytes& host_date,
                                      const Bytes& host_time, const Bytes& mac2);

// 8.8 Purchase
InitializeForPurchaseResponse initialize_for_purchase(Card& card, WalletType wallet,
                                                      uint8_t key_id, uint32_t amount,
                                                      const Bytes& terminal_id);
DebitResponse debit_for_purchase(Card& card, uint32_t terminal_txn_seq, const Bytes& date,
                                 const Bytes& time, const Bytes& mac1);

// 8.9 Composite application purchase (CAPP)
InitializeForPurchaseResponse initialize_for_capp_purchase(Card& card, uint8_t key_id,
                                                           uint32_t amount,
                                                           const Bytes& terminal_id);
UpdateCappDataCacheResponse update_capp_data_cache(Card& card, uint8_t p1,
                                                   uint8_t short_file_id,
                                                   CappRecordMode mode, const Bytes& data,
                                                   const LineProtection& protection = {});
DebitResponse debit_for_capp_purchase(Card& card, uint32_t terminal_txn_seq,
                                      const Bytes& date, const Bytes& time,
                                      const Bytes& mac1);

// 8.10 Unload
InitializeForUnloadResponse initialize_for_unload(Card& card, uint8_t key_id, uint32_t amount,
                                                  const Bytes& terminal_id,
                                                  WalletType wallet = WalletType::ED);
CreditForUnloadResponse credit_for_unload(Card& card, const Bytes& host_date,
                                          const Bytes& host_time, const Bytes& mac2);

// 8.11 Cash withdraw
InitializeForCashWithdrawResponse initialize_for_cash_withdraw(Card& card, uint8_t key_id,
                                                              uint32_t amount,
                                                              const Bytes& terminal_id);
DebitResponse debit_for_cash_withdraw(Card& card, uint32_t terminal_txn_seq,
                                      const Bytes& date, const Bytes& time,
                                      const Bytes& mac1);

// 8.12 Update overdraw limit
InitializeForUpdateResponse initialize_for_update(Card& card, uint8_t key_id,
                                                  const Bytes& terminal_id);
UpdateOverdrawLimitResponse update_overdraw_limit(Card& card, uint32_t new_overdraft_limit,
                                                  const Bytes& date, const Bytes& time,
                                                  const Bytes& mac2);

// 8.13 Get transaction prove
GetTransactionProveResponse get_transaction_prove(Card& card, uint8_t txn_type,
                                                  uint16_t txn_seq);

// 8.14 Get balance
GetBalanceResponse get_balance(Card& card, WalletType wallet);

// 9.1 Initialise grey lock
InitializeForGreyLockResponse initialize_for_grey_lock(Card& card, WalletType wallet,
                                                       uint8_t key_id,
                                                       const Bytes& terminal_id);
// 9.2 Grey lock
GreyLockResponse grey_lock(Card& card, uint32_t terminal_txn_seq, const Bytes& terminal_random,
                           const Bytes& date, const Bytes& time, const Bytes& mac1,
                           uint8_t le = 0x08);
// 9.3 Debit for unlock
DebitForUnlockResponse debit_for_unlock(Card& card, WalletType wallet, uint32_t amount,
                                        uint16_t offline_txn_seq, const Bytes& terminal_id,
                                        uint32_t terminal_txn_seq, const Bytes& date,
                                        const Bytes& time, const Bytes& gmac);
// 9.4 Initialise grey unlock
InitializeForGreyUnlockResponse initialize_for_grey_unlock(Card& card, WalletType wallet,
                                                           uint8_t key_id,
                                                           const Bytes& terminal_id);
// 9.5 Grey unlock
GreyUnlockResponse grey_unlock(Card& card, uint32_t amount, const Bytes& date,
                               const Bytes& time, const Bytes& mac2, uint8_t le = 0x08);

// Table 1.1 commands not detailed in chapters 7-9
GetResponseResponse get_response(Card& card, uint8_t le);
UnblockResponse unblock(Card& card, uint8_t p1, uint8_t p2, const Bytes& data = {},
                        std::optional<uint8_t> le = std::nullopt);
PullResponse pull(Card& card, uint8_t p1, uint8_t p2, const Bytes& data = {},
                  std::optional<uint8_t> le = std::nullopt);
ChargeResponse charge(Card& card, uint8_t p1, uint8_t p2, const Bytes& data = {},
                      std::optional<uint8_t> le = std::nullopt);

// Table 1.1 also lists alternate INS bytes D0 (UPDATE BINARY) and D2 (UPDATE RECORD).
// They are selected through the `use_alternate_ins` argument above.

}  // namespace fmcos
