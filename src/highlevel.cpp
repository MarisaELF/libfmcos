#include "fmcos/highlevel.hpp"

#include <cctype>
#include <sstream>
#include <stdexcept>

namespace fmcos {

namespace {

void require_key(const Bytes& key) {
    if (key.size() != 8 && key.size() != 16 && key.size() != 24) {
        throw std::invalid_argument("DES key must be 8, 16 or 24 bytes");
    }
}

Bytes concat(std::initializer_list<Bytes> parts) {
    Bytes out;
    size_t total = 0;
    for (const auto& p : parts) total += p.size();
    out.reserve(total);
    for (const auto& p : parts) out.insert(out.end(), p.begin(), p.end());
    return out;
}

bool verify_pin_if_requested(Card& card, uint8_t pin_key_id, const Bytes& pin,
                             std::string& error) {
    if (pin.empty()) return true;
    auto r = verify_pin(card, pin_key_id, pin);
    if (!r.ok()) {
        error = "VERIFY PIN failed: " + status_word_name(r.sw());
        if (r.verify_failed()) {
            error += " (remaining tries: " + std::to_string(r.remaining_tries()) + ")";
        }
        return false;
    }
    return true;
}

}  // namespace

// ---------------------------------------------------------------------------
// High-level authentication
// ---------------------------------------------------------------------------

ExternalAuthResult external_authenticate_with_key(Card& card, uint8_t key_id, const Bytes& key,
                                                  uint8_t challenge_len) {
    require_key(key);
    if (challenge_len != 4 && challenge_len != 8) {
        throw std::invalid_argument("challenge length must be 4 or 8");
    }
    ExternalAuthResult result;
    result.challenge = get_challenge(card, challenge_len);
    if (!result.challenge.ok()) return result;
    if (result.challenge.random.size() < challenge_len) {
        result.authenticate.sw1 = static_cast<uint8_t>(result.challenge.sw() >> 8);
        result.authenticate.sw2 = static_cast<uint8_t>(result.challenge.sw() & 0xFF);
        return result;
    }
    Bytes block = result.challenge.random;
    block.resize(challenge_len);
    if (block.size() > 8) throw std::runtime_error("challenge longer than one DES block");
    while (block.size() < 8) block.push_back(0x00);
    result.encrypted_random = cipher_encrypt_block(key, block);
    result.authenticate = external_authenticate(card, key_id, result.encrypted_random);
    return result;
}

// ---------------------------------------------------------------------------
// Transaction crypto helpers
// ---------------------------------------------------------------------------

uint8_t purchase_transaction_type(WalletType wallet) {
    return wallet == WalletType::ED ? 0x05 : 0x06;
}

uint8_t load_transaction_type(WalletType wallet) {
    return wallet == WalletType::ED ? 0x01 : 0x02;
}

Bytes calc_load_mac1(const Bytes& process_key, uint32_t old_balance, uint32_t amount,
                     WalletType wallet, const Bytes& terminal_id) {
    if (terminal_id.size() != 6) throw std::invalid_argument("terminal ID must be 6 bytes");
    return transaction_mac(process_key,
                           concat({be32(old_balance), be32(amount),
                                   Bytes{load_transaction_type(wallet)}, terminal_id}));
}

Bytes calc_credit_for_load_mac2(const Bytes& process_key, uint32_t amount, WalletType wallet,
                                const Bytes& terminal_id, const Bytes& host_date,
                                const Bytes& host_time) {
    if (terminal_id.size() != 6 || host_date.size() != 4 || host_time.size() != 3) {
        throw std::invalid_argument("invalid terminal ID / host date / host time length");
    }
    return transaction_mac(
        process_key, concat({be32(amount), Bytes{load_transaction_type(wallet)}, terminal_id,
                             host_date, host_time}));
}

Bytes calc_purchase_mac1(const Bytes& process_key, uint32_t amount, WalletType wallet,
                         const Bytes& terminal_id, const Bytes& terminal_date,
                         const Bytes& terminal_time) {
    if (terminal_id.size() != 6 || terminal_date.size() != 4 || terminal_time.size() != 3) {
        throw std::invalid_argument("invalid terminal ID / date / time length");
    }
    return transaction_mac(
        process_key, concat({be32(amount), Bytes{purchase_transaction_type(wallet)}, terminal_id,
                             terminal_date, terminal_time}));
}

Bytes calc_capp_purchase_mac1(const Bytes& process_key, uint32_t amount,
                              const Bytes& terminal_id, const Bytes& terminal_date,
                              const Bytes& terminal_time) {
    if (terminal_id.size() != 6 || terminal_date.size() != 4 || terminal_time.size() != 3) {
        throw std::invalid_argument("invalid terminal ID / date / time length");
    }
    return transaction_mac(process_key,
                           concat({be32(amount), Bytes{0x09}, terminal_id, terminal_date,
                                   terminal_time}));
}

Bytes calc_cash_withdraw_mac1(const Bytes& process_key, uint32_t amount,
                              const Bytes& terminal_id, const Bytes& terminal_date,
                              const Bytes& terminal_time) {
    if (terminal_id.size() != 6 || terminal_date.size() != 4 || terminal_time.size() != 3) {
        throw std::invalid_argument("invalid terminal ID / date / time length");
    }
    return transaction_mac(process_key,
                           concat({be32(amount), Bytes{0x04}, terminal_id, terminal_date,
                                   terminal_time}));
}

Bytes calc_debit_mac2(const Bytes& process_key, uint32_t amount) {
    return transaction_mac(process_key, be32(amount));
}

Bytes calc_unload_mac1(const Bytes& process_key, uint32_t old_balance, uint32_t amount,
                       const Bytes& terminal_id) {
    if (terminal_id.size() != 6) throw std::invalid_argument("terminal ID must be 6 bytes");
    return transaction_mac(process_key,
                           concat({be32(old_balance), be32(amount), Bytes{0x03}, terminal_id}));
}

Bytes calc_credit_for_unload_mac2(const Bytes& process_key, uint32_t amount,
                                  const Bytes& terminal_id, const Bytes& host_date,
                                  const Bytes& host_time) {
    if (terminal_id.size() != 6 || host_date.size() != 4 || host_time.size() != 3) {
        throw std::invalid_argument("invalid terminal ID / host date / host time length");
    }
    return transaction_mac(
        process_key,
        concat({be32(amount), Bytes{0x03}, terminal_id, host_date, host_time}));
}

Bytes calc_credit_for_unload_mac3(const Bytes& process_key, uint32_t new_balance,
                                  uint16_t old_online_seq, uint32_t amount,
                                  const Bytes& terminal_id, const Bytes& host_date,
                                  const Bytes& host_time) {
    if (terminal_id.size() != 6 || host_date.size() != 4 || host_time.size() != 3) {
        throw std::invalid_argument("invalid terminal ID / host date / host time length");
    }
    return transaction_mac(
        process_key, concat({be32(new_balance), be16(old_online_seq), be32(amount), Bytes{0x03},
                             terminal_id, host_date, host_time}));
}

Bytes calc_update_overdraw_mac1(const Bytes& process_key, uint32_t old_balance,
                                uint32_t old_overdraft_limit, const Bytes& terminal_id) {
    if (terminal_id.size() != 6) throw std::invalid_argument("terminal ID must be 6 bytes");
    if (old_overdraft_limit > 0xFFFFFF) throw std::invalid_argument("overdraft limit exceeds 3 bytes");
    return transaction_mac(
        process_key,
        concat({be32(old_balance), be24(old_overdraft_limit), Bytes{0x07}, terminal_id}));
}

Bytes calc_update_overdraw_mac2(const Bytes& process_key, uint32_t new_overdraft_limit,
                                const Bytes& terminal_id, const Bytes& date,
                                const Bytes& time) {
    if (terminal_id.size() != 6 || date.size() != 4 || time.size() != 3) {
        throw std::invalid_argument("invalid terminal ID / date / time length");
    }
    if (new_overdraft_limit > 0xFFFFFF) throw std::invalid_argument("overdraft limit exceeds 3 bytes");
    return transaction_mac(process_key,
                           concat({be24(new_overdraft_limit), Bytes{0x07}, terminal_id, date,
                                   time}));
}

Bytes calc_tac(const Bytes& dtk, const Bytes& data) {
    Bytes single = xor_key_halves(dtk);
    return transaction_mac(single, data);
}

Bytes calc_grey_lock_mac1(const Bytes& process_key, WalletType wallet, const Bytes& terminal_id,
                          const Bytes& date, const Bytes& time) {
    if (terminal_id.size() != 6 || date.size() != 4 || time.size() != 3) {
        throw std::invalid_argument("invalid terminal ID / date / time length");
    }
    uint8_t type = wallet == WalletType::ED ? 0x91 : 0x92;
    return transaction_mac(process_key, concat({Bytes{type}, terminal_id, date, time}));
}

Bytes calc_debit_for_unlock_gmac(const Bytes& process_key, uint32_t amount) {
    return transaction_mac(process_key, be32(amount));
}

// ---------------------------------------------------------------------------
// Transaction flows
// ---------------------------------------------------------------------------

LoadTransactionResult perform_load_transaction(Card& card, const LoadTransactionRequest& request) {
    require_key(request.key);
    LoadTransactionResult result;
    if (!verify_pin_if_requested(card, request.pin_key_id, request.pin, result.error)) {
        return result;
    }
    result.init = initialize_for_load(card, request.wallet, request.key_id, request.amount,
                                      request.terminal_id);
    if (!result.init.ok()) {
        result.error = "INITIALIZE FOR LOAD failed: " + status_word_name(result.init.sw());
        return result;
    }
    if (!result.init.parsed) {
        result.error = "malformed INITIALIZE FOR LOAD response";
        return result;
    }
    result.process_key = derive_process_key_online(request.key, result.init.random,
                                                   result.init.online_txn_seq);
    result.calculated_mac1 = calc_load_mac1(result.process_key, result.init.old_balance,
                                            request.amount, request.wallet, request.terminal_id);
    result.mac1_verified = result.calculated_mac1 == result.init.mac1;
    if (request.verify_card_mac1 && !result.mac1_verified) {
        result.error = "card MAC1 verification failed";
        return result;
    }
    result.mac2 = calc_credit_for_load_mac2(result.process_key, request.amount, request.wallet,
                                            request.terminal_id, request.host_date,
                                            request.host_time);
    result.credit = credit_for_load(card, request.host_date, request.host_time, result.mac2);
    if (!result.credit.ok()) {
        result.error = "CREDIT FOR LOAD failed: " + status_word_name(result.credit.sw());
        return result;
    }
    result.success = true;
    return result;
}

PurchaseTransactionResult perform_purchase_transaction(Card& card,
                                                       const PurchaseTransactionRequest& request) {
    require_key(request.key);
    PurchaseTransactionResult result;
    if (!verify_pin_if_requested(card, request.pin_key_id, request.pin, result.error)) {
        return result;
    }
    result.init = initialize_for_purchase(card, request.wallet, request.key_id, request.amount,
                                          request.terminal_id);
    if (!result.init.ok()) {
        result.error = "INITIALIZE FOR PURCHASE failed: " + status_word_name(result.init.sw());
        return result;
    }
    if (!result.init.parsed) {
        result.error = "malformed INITIALIZE FOR PURCHASE response";
        return result;
    }
    result.process_key = derive_process_key_offline(request.key, result.init.random,
                                                    result.init.offline_txn_seq,
                                                    request.terminal_txn_seq);
    result.mac1 = calc_purchase_mac1(result.process_key, request.amount, request.wallet,
                                     request.terminal_id, request.terminal_date,
                                     request.terminal_time);
    result.debit = debit_for_purchase(card, request.terminal_txn_seq, request.terminal_date,
                                      request.terminal_time, result.mac1);
    if (!result.debit.ok()) {
        result.error = "DEBIT FOR PURCHASE failed: " + status_word_name(result.debit.sw());
        return result;
    }
    result.calculated_mac2 = calc_debit_mac2(result.process_key, request.amount);
    result.mac2_verified = result.calculated_mac2 == result.debit.mac2;
    if (request.verify_card_mac2 && !result.mac2_verified) {
        result.error = "card MAC2 verification failed";
        return result;
    }
    result.success = true;
    return result;
}

CappPurchaseTransactionResult perform_capp_purchase_transaction(
    Card& card, const CappPurchaseTransactionRequest& request) {
    require_key(request.key);
    CappPurchaseTransactionResult result;
    if (!verify_pin_if_requested(card, request.pin_key_id, request.pin, result.error)) {
        return result;
    }
    result.init = initialize_for_capp_purchase(card, request.key_id, request.amount,
                                               request.terminal_id);
    if (!result.init.ok()) {
        result.error = "INITIALIZE FOR CAPP PURCHASE failed: " + status_word_name(result.init.sw());
        return result;
    }
    if (!result.init.parsed) {
        result.error = "malformed INITIALIZE FOR CAPP PURCHASE response";
        return result;
    }
    result.process_key = derive_process_key_offline(request.key, result.init.random,
                                                    result.init.offline_txn_seq,
                                                    request.terminal_txn_seq);
    for (const auto& update : request.cache_updates) {
        UpdateCappDataCacheResponse r = update_capp_data_cache(
            card, update.p1, update.short_file_id, update.mode, update.data, update.protection);
        result.cache_responses.push_back(r);
        if (!r.ok()) {
            result.error = "UPDATE CAPP DATA CACHE failed: " + status_word_name(r.sw());
            return result;
        }
    }
    result.mac1 = calc_capp_purchase_mac1(result.process_key, request.amount, request.terminal_id,
                                          request.terminal_date, request.terminal_time);
    result.debit = debit_for_capp_purchase(card, request.terminal_txn_seq, request.terminal_date,
                                           request.terminal_time, result.mac1);
    if (!result.debit.ok()) {
        result.error = "DEBIT FOR CAPP PURCHASE failed: " + status_word_name(result.debit.sw());
        return result;
    }
    result.calculated_mac2 = calc_debit_mac2(result.process_key, request.amount);
    result.mac2_verified = result.calculated_mac2 == result.debit.mac2;
    if (request.verify_card_mac2 && !result.mac2_verified) {
        result.error = "card MAC2 verification failed";
        return result;
    }
    result.success = true;
    return result;
}

UnloadTransactionResult perform_unload_transaction(Card& card,
                                                   const UnloadTransactionRequest& request) {
    require_key(request.key);
    UnloadTransactionResult result;
    if (!verify_pin_if_requested(card, request.pin_key_id, request.pin, result.error)) {
        return result;
    }
    result.init = initialize_for_unload(card, request.key_id, request.amount, request.terminal_id,
                                        request.wallet);
    if (!result.init.ok()) {
        result.error = "INITIALIZE FOR UNLOAD failed: " + status_word_name(result.init.sw());
        return result;
    }
    if (!result.init.parsed) {
        result.error = "malformed INITIALIZE FOR UNLOAD response";
        return result;
    }
    result.process_key = derive_process_key_online(request.key, result.init.random,
                                                   result.init.online_txn_seq);
    result.calculated_mac1 = calc_unload_mac1(result.process_key, result.init.old_balance,
                                              request.amount, request.terminal_id);
    result.mac1_verified = result.calculated_mac1 == result.init.mac1;
    if (request.verify_card_mac1 && !result.mac1_verified) {
        result.error = "card MAC1 verification failed";
        return result;
    }
    result.mac2 = calc_credit_for_unload_mac2(result.process_key, request.amount,
                                              request.terminal_id, request.host_date,
                                              request.host_time);
    result.credit = credit_for_unload(card, request.host_date, request.host_time, result.mac2);
    if (!result.credit.ok()) {
        result.error = "CREDIT FOR UNLOAD failed: " + status_word_name(result.credit.sw());
        return result;
    }
    uint32_t new_balance = result.init.old_balance >= request.amount
                               ? result.init.old_balance - request.amount
                               : 0;
    result.calculated_mac3 = calc_credit_for_unload_mac3(
        result.process_key, new_balance, result.init.online_txn_seq, request.amount,
        request.terminal_id, request.host_date, request.host_time);
    result.mac3_verified = result.calculated_mac3 == result.credit.mac3;
    result.success = true;
    return result;
}

CashWithdrawTransactionResult perform_cash_withdraw_transaction(
    Card& card, const CashWithdrawTransactionRequest& request) {
    require_key(request.key);
    CashWithdrawTransactionResult result;
    if (!verify_pin_if_requested(card, request.pin_key_id, request.pin, result.error)) {
        return result;
    }
    result.init = initialize_for_cash_withdraw(card, request.key_id, request.amount,
                                               request.terminal_id);
    if (!result.init.ok()) {
        result.error = "INITIALIZE FOR CASH WITHDRAW failed: " +
                       status_word_name(result.init.sw());
        return result;
    }
    if (!result.init.parsed) {
        result.error = "malformed INITIALIZE FOR CASH WITHDRAW response";
        return result;
    }
    result.process_key = derive_process_key_offline(request.key, result.init.random,
                                                    result.init.offline_txn_seq,
                                                    request.terminal_txn_seq);
    result.mac1 = calc_cash_withdraw_mac1(result.process_key, request.amount, request.terminal_id,
                                          request.terminal_date, request.terminal_time);
    result.debit = debit_for_cash_withdraw(card, request.terminal_txn_seq, request.terminal_date,
                                           request.terminal_time, result.mac1);
    if (!result.debit.ok()) {
        result.error = "DEBIT FOR CASH WITHDRAW failed: " + status_word_name(result.debit.sw());
        return result;
    }
    result.calculated_mac2 = calc_debit_mac2(result.process_key, request.amount);
    result.mac2_verified = result.calculated_mac2 == result.debit.mac2;
    if (request.verify_card_mac2 && !result.mac2_verified) {
        result.error = "card MAC2 verification failed";
        return result;
    }
    result.success = true;
    return result;
}

UpdateOverdrawTransactionResult perform_update_overdraw_transaction(
    Card& card, const UpdateOverdrawTransactionRequest& request) {
    require_key(request.key);
    UpdateOverdrawTransactionResult result;
    if (!verify_pin_if_requested(card, request.pin_key_id, request.pin, result.error)) {
        return result;
    }
    result.init = initialize_for_update(card, request.key_id, request.terminal_id);
    if (!result.init.ok()) {
        result.error = "INITIALIZE FOR UPDATE failed: " + status_word_name(result.init.sw());
        return result;
    }
    if (!result.init.parsed) {
        result.error = "malformed INITIALIZE FOR UPDATE response";
        return result;
    }
    result.process_key = derive_process_key_online(request.key, result.init.random,
                                                   result.init.online_txn_seq);
    result.calculated_mac1 = calc_update_overdraw_mac1(
        result.process_key, result.init.old_balance, result.init.old_overdraft_limit,
        request.terminal_id);
    result.mac1_verified = result.calculated_mac1 == result.init.mac1;
    if (request.verify_card_mac1 && !result.mac1_verified) {
        result.error = "card MAC1 verification failed";
        return result;
    }
    result.mac2 = calc_update_overdraw_mac2(result.process_key, request.new_overdraft_limit,
                                            request.terminal_id, request.host_date,
                                            request.host_time);
    result.update = update_overdraw_limit(card, request.new_overdraft_limit, request.host_date,
                                          request.host_time, result.mac2);
    if (!result.update.ok()) {
        result.error = "UPDATE OVERDRAW LIMIT failed: " + status_word_name(result.update.sw());
        return result;
    }
    result.success = true;
    return result;
}

GreyLockTransactionResult perform_grey_lock_transaction(Card& card,
                                                        const GreyLockTransactionRequest& request) {
    require_key(request.grey_key);
    GreyLockTransactionResult result;
    if (!verify_pin_if_requested(card, request.pin_key_id, request.pin, result.error)) {
        return result;
    }
    result.init = initialize_for_grey_lock(card, request.wallet, request.key_id,
                                           request.terminal_id);
    if (!result.init.ok()) {
        result.error = "INITIALIZE FOR GREY LOCK failed: " + status_word_name(result.init.sw());
        return result;
    }
    if (!result.init.parsed) {
        result.error = "malformed INITIALIZE FOR GREY LOCK response";
        return result;
    }
    result.temp_key = derive_grey_temp_key(request.grey_key, result.init.random,
                                           result.init.online_txn_seq, request.terminal_txn_seq);
    result.process_key = derive_grey_process_key(result.temp_key, request.terminal_random);
    result.mac1 = calc_grey_lock_mac1(result.process_key, request.wallet, request.terminal_id,
                                      request.date, request.time);
    result.lock = grey_lock(card, request.terminal_txn_seq, request.terminal_random, request.date,
                            request.time, result.mac1);
    if (!result.lock.ok()) {
        result.error = "GREY LOCK failed: " + status_word_name(result.lock.sw());
        return result;
    }
    result.success = true;
    return result;
}

GreyUnlockDebitResult perform_debit_for_unlock(Card& card,
                                               const GreyLockTransactionResult& lock_result,
                                               WalletType wallet,
                                               const DebitForUnlockRequest& request) {
    GreyUnlockDebitResult result;
    if (!lock_result.success || lock_result.process_key.empty()) {
        result.error = "a successful GREY LOCK flow is required first";
        return result;
    }
    result.gmac = calc_debit_for_unlock_gmac(lock_result.process_key, request.amount);
    result.debit = debit_for_unlock(card, wallet, request.amount, request.offline_txn_seq,
                                    request.terminal_id, request.terminal_txn_seq, request.date,
                                    request.time, result.gmac);
    if (!result.debit.ok()) {
        result.error = "DEBIT FOR UNLOCK failed: " + status_word_name(result.debit.sw());
        return result;
    }
    result.success = true;
    return result;
}

// ---------------------------------------------------------------------------
// Convenience navigation
// ---------------------------------------------------------------------------

SelectResponse select_by_fid_path(Card& card, const std::vector<uint16_t>& path) {
    SelectResponse r = select_mf(card);
    if (!r.ok()) return r;
    for (uint16_t fid : path) {
        r = select_file_id(card, fid);
        if (!r.ok()) return r;
    }
    return r;
}

}  // namespace fmcos
