#pragma once

#include "fmcos/commands.hpp"

#include <optional>
#include <string>
#include <vector>

namespace fmcos {

// ---------------------------------------------------------------------------
// High-level authentication
// ---------------------------------------------------------------------------

struct ExternalAuthResult {
    GetChallengeResponse challenge;
    Bytes encrypted_random;
    ExternalAuthenticateResponse authenticate;
    bool success() const { return challenge.ok() && authenticate.ok(); }
};

/**
 * High-level external authentication: GET CHALLENGE, pad the random with zeroes to 8 bytes,
 * encrypt with the supplied Single/3DES key and send EXTERNAL AUTHENTICATE.
 * `challenge_len` is normally 4 (the card returns 4 bytes which are padded to 8).
 */
ExternalAuthResult external_authenticate_with_key(Card& card, uint8_t key_id, const Bytes& key,
                                                  uint8_t challenge_len = 4);

// ---------------------------------------------------------------------------
// Transaction crypto helpers (manual chapter 8 formulas)
// ---------------------------------------------------------------------------

uint8_t purchase_transaction_type(WalletType wallet);  // 05 ED, 06 EP
uint8_t load_transaction_type(WalletType wallet);      // 01 ED, 02 EP

Bytes calc_load_mac1(const Bytes& process_key, uint32_t old_balance, uint32_t amount,
                     WalletType wallet, const Bytes& terminal_id);
Bytes calc_credit_for_load_mac2(const Bytes& process_key, uint32_t amount, WalletType wallet,
                                const Bytes& terminal_id, const Bytes& host_date,
                                const Bytes& host_time);
Bytes calc_purchase_mac1(const Bytes& process_key, uint32_t amount, WalletType wallet,
                         const Bytes& terminal_id, const Bytes& terminal_date,
                         const Bytes& terminal_time);
Bytes calc_capp_purchase_mac1(const Bytes& process_key, uint32_t amount,
                              const Bytes& terminal_id, const Bytes& terminal_date,
                              const Bytes& terminal_time);
Bytes calc_cash_withdraw_mac1(const Bytes& process_key, uint32_t amount,
                              const Bytes& terminal_id, const Bytes& terminal_date,
                              const Bytes& terminal_time);
/** MAC2 returned by debit commands: MAC(process_key, 4-byte amount). */
Bytes calc_debit_mac2(const Bytes& process_key, uint32_t amount);
Bytes calc_unload_mac1(const Bytes& process_key, uint32_t old_balance, uint32_t amount,
                       const Bytes& terminal_id);
Bytes calc_credit_for_unload_mac2(const Bytes& process_key, uint32_t amount,
                                  const Bytes& terminal_id, const Bytes& host_date,
                                  const Bytes& host_time);
Bytes calc_credit_for_unload_mac3(const Bytes& process_key, uint32_t new_balance,
                                  uint16_t old_online_seq, uint32_t amount,
                                  const Bytes& terminal_id, const Bytes& host_date,
                                  const Bytes& host_time);
Bytes calc_update_overdraw_mac1(const Bytes& process_key, uint32_t old_balance,
                                uint32_t old_overdraft_limit, const Bytes& terminal_id);
Bytes calc_update_overdraw_mac2(const Bytes& process_key, uint32_t new_overdraft_limit,
                                const Bytes& terminal_id, const Bytes& date,
                                const Bytes& time);
/** TAC calculation: XOR the two halves of the 16-byte DTK, then PBOC MAC over data. */
Bytes calc_tac(const Bytes& dtk, const Bytes& data);

// Grey-lock crypto helpers
Bytes calc_grey_lock_mac1(const Bytes& process_key, WalletType wallet, const Bytes& terminal_id,
                          const Bytes& date, const Bytes& time);
Bytes calc_debit_for_unlock_gmac(const Bytes& process_key, uint32_t amount);

// ---------------------------------------------------------------------------
// High-level transaction flows
// ---------------------------------------------------------------------------

struct LoadTransactionRequest {
    WalletType wallet = WalletType::ED;
    uint8_t key_id = 0;
    uint32_t amount = 0;       // big-endian 4-byte amount on the wire
    Bytes terminal_id;         // 6 bytes
    Bytes host_date;           // 4 bytes (packed BCD YYYYMMDD, see bcd_date)
    Bytes host_time;           // 3 bytes (packed BCD HHMMSS, see bcd_time)
    Bytes key;                 // load key, 8/16/24 bytes
    bool verify_card_mac1 = true;
    // Optional: if pin is non-empty, VERIFY PIN is issued before INITIALIZE FOR LOAD.
    // Some FMCOS cards require PIN verification for ED/EP load transactions.
    uint8_t pin_key_id = 0;
    Bytes pin;
};

struct LoadTransactionResult {
    bool success = false;
    std::string error;
    InitializeForLoadResponse init;
    Bytes process_key;
    Bytes calculated_mac1;
    bool mac1_verified = false;
    Bytes mac2;
    CreditForLoadResponse credit;
};

LoadTransactionResult perform_load_transaction(Card& card, const LoadTransactionRequest& request);

struct PurchaseTransactionRequest {
    WalletType wallet = WalletType::ED;
    uint8_t key_id = 0;
    uint32_t amount = 0;
    Bytes terminal_id;          // 6 bytes
    uint32_t terminal_txn_seq = 0;
    Bytes terminal_date;        // 4 bytes
    Bytes terminal_time;        // 3 bytes
    Bytes key;                  // purchase key, 8/16/24 bytes
    bool verify_card_mac2 = true;
    uint8_t pin_key_id = 0;     // optional PIN verified before INITIALIZE FOR PURCHASE
    Bytes pin;
};

struct PurchaseTransactionResult {
    bool success = false;
    std::string error;
    InitializeForPurchaseResponse init;
    Bytes process_key;
    Bytes mac1;
    DebitResponse debit;
    Bytes calculated_mac2;
    bool mac2_verified = false;
};

PurchaseTransactionResult perform_purchase_transaction(Card& card,
                                                       const PurchaseTransactionRequest& request);

struct CappCacheUpdate {
    uint8_t p1 = 0;  // record number or composite application type identifier
    uint8_t short_file_id = 0;
    CappRecordMode mode = CappRecordMode::FirstByIdentifier;
    Bytes data;
    LineProtection protection;
};

struct CappPurchaseTransactionRequest {
    uint8_t key_id = 0;
    uint32_t amount = 0;
    Bytes terminal_id;
    uint32_t terminal_txn_seq = 0;
    Bytes terminal_date;
    Bytes terminal_time;
    Bytes key;
    std::vector<CappCacheUpdate> cache_updates;
    bool verify_card_mac2 = true;
    uint8_t pin_key_id = 0;     // optional PIN verified before INITIALIZE FOR CAPP PURCHASE
    Bytes pin;
};

struct CappPurchaseTransactionResult {
    bool success = false;
    std::string error;
    InitializeForPurchaseResponse init;
    Bytes process_key;
    Bytes mac1;
    std::vector<UpdateCappDataCacheResponse> cache_responses;
    DebitResponse debit;
    Bytes calculated_mac2;
    bool mac2_verified = false;
};

CappPurchaseTransactionResult perform_capp_purchase_transaction(
    Card& card, const CappPurchaseTransactionRequest& request);

struct UnloadTransactionRequest {
    WalletType wallet = WalletType::ED;  // only ED is defined by the manual
    uint8_t key_id = 0;
    uint32_t amount = 0;
    Bytes terminal_id;
    Bytes host_date;
    Bytes host_time;
    Bytes key;
    bool verify_card_mac1 = true;
    uint8_t pin_key_id = 0;     // optional PIN verified before INITIALIZE FOR UNLOAD
    Bytes pin;
};

struct UnloadTransactionResult {
    bool success = false;
    std::string error;
    InitializeForUnloadResponse init;
    Bytes process_key;
    Bytes calculated_mac1;
    bool mac1_verified = false;
    Bytes mac2;
    CreditForUnloadResponse credit;
    Bytes calculated_mac3;
    bool mac3_verified = false;
};

UnloadTransactionResult perform_unload_transaction(Card& card,
                                                   const UnloadTransactionRequest& request);

struct CashWithdrawTransactionRequest {
    uint8_t key_id = 0;
    uint32_t amount = 0;
    Bytes terminal_id;
    uint32_t terminal_txn_seq = 0;
    Bytes terminal_date;
    Bytes terminal_time;
    Bytes key;
    bool verify_card_mac2 = true;
    uint8_t pin_key_id = 0;     // optional PIN verified before INITIALIZE FOR CASH WITHDRAW
    Bytes pin;
};

struct CashWithdrawTransactionResult {
    bool success = false;
    std::string error;
    InitializeForCashWithdrawResponse init;
    Bytes process_key;
    Bytes mac1;
    DebitResponse debit;
    Bytes calculated_mac2;
    bool mac2_verified = false;
};

CashWithdrawTransactionResult perform_cash_withdraw_transaction(
    Card& card, const CashWithdrawTransactionRequest& request);

struct UpdateOverdrawTransactionRequest {
    uint8_t key_id = 0;
    uint32_t new_overdraft_limit = 0;
    Bytes terminal_id;
    Bytes host_date;
    Bytes host_time;
    Bytes key;
    bool verify_card_mac1 = true;
    uint8_t pin_key_id = 0;     // optional PIN verified before INITIALIZE FOR UPDATE
    Bytes pin;
};

struct UpdateOverdrawTransactionResult {
    bool success = false;
    std::string error;
    InitializeForUpdateResponse init;
    Bytes process_key;
    Bytes calculated_mac1;
    bool mac1_verified = false;
    Bytes mac2;
    UpdateOverdrawLimitResponse update;
};

UpdateOverdrawTransactionResult perform_update_overdraw_transaction(
    Card& card, const UpdateOverdrawTransactionRequest& request);

struct GreyLockTransactionRequest {
    WalletType wallet = WalletType::ED;
    uint8_t key_id = 0;
    Bytes terminal_id;
    uint32_t terminal_txn_seq = 0;
    Bytes terminal_random;  // 4 bytes
    Bytes date;             // 4 bytes
    Bytes time;             // 3 bytes
    Bytes grey_key;         // grey-lock key
    uint8_t pin_key_id = 0; // optional PIN verified before INITIALIZE FOR GREY LOCK
    Bytes pin;
};

struct GreyLockTransactionResult {
    bool success = false;
    std::string error;
    InitializeForGreyLockResponse init;
    Bytes temp_key;
    Bytes process_key;
    Bytes mac1;
    GreyLockResponse lock;
};

GreyLockTransactionResult perform_grey_lock_transaction(Card& card,
                                                        const GreyLockTransactionRequest& request);

struct DebitForUnlockRequest {
    uint32_t amount = 0;
    uint16_t offline_txn_seq = 0;
    Bytes terminal_id;
    uint32_t terminal_txn_seq = 0;
    Bytes date;
    Bytes time;
};

/** Complete GREY LOCK then DEBIT FOR UNLOCK flow using the process key from the lock step. */
struct GreyUnlockDebitResult {
    bool success = false;
    std::string error;
    Bytes gmac;
    DebitForUnlockResponse debit;
};

GreyUnlockDebitResult perform_debit_for_unlock(Card& card,
                                               const GreyLockTransactionResult& lock_result,
                                               WalletType wallet,
                                               const DebitForUnlockRequest& request);

// ---------------------------------------------------------------------------
// Directory enumeration scanner
// ---------------------------------------------------------------------------

struct DirectoryScanOptions {
    // Start point. If start_by_name is true the DF is selected by name from MF,
    // otherwise start_fid is selected (3F00 means MF itself).
    bool start_by_name = false;
    Bytes start_name;
    uint16_t start_fid = 0x3F00;

    bool recursive = true;
    size_t max_depth = 3;

    // Candidate file identifiers to try inside every directory. If explicit_fids
    // is non-empty it is used instead of [fid_range_begin, fid_range_end].
    std::vector<uint16_t> explicit_fids;
    uint16_t fid_range_begin = 0x0000;
    uint16_t fid_range_end = 0xFFFF;
};

/**
 * Scan files by enumerating FIDs with SELECT (FMCOS has no directory-listing command).
 * Returns a JSON document describing the tree, or an object with "ok": false on failure.
 * Directories selected by FID are expected to return an FCI containing tag 6F.
 * The card is restored to the starting directory when scanning completes.
 */
std::string scan_files_json(Card& card, const DirectoryScanOptions& options = {});

/** Convenience variants. */
std::string scan_files_json(Card& card, uint16_t start_fid, bool recursive);
std::string scan_files_json(Card& card, const Bytes& start_name, bool recursive);

/** Select MF, then follow a list of child FIDs. Stops on the first failure. */
SelectResponse select_by_fid_path(Card& card, const std::vector<uint16_t>& path);

}  // namespace fmcos
