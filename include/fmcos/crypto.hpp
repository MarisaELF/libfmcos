#pragma once

#include "fmcos/types.hpp"

namespace fmcos {

// ---------------------------------------------------------------------------
// Self-contained DES / Triple-DES (no external crypto library)
// ---------------------------------------------------------------------------

/** Encrypt one 8-byte block with an 8-byte DES key. */
Bytes des_encrypt_block(const Bytes& key8, const Bytes& block8);
/** Decrypt one 8-byte block with an 8-byte DES key. */
Bytes des_decrypt_block(const Bytes& key8, const Bytes& block8);

/**
 * Encrypt one 8-byte block using FMCOS key rules:
 *   8-byte key  -> Single DES
 *   16-byte key -> Triple-DES EDE (K1, K2, K1)
 *   24-byte key -> Triple-DES EDE (K1, K2, K3)
 */
Bytes cipher_encrypt_block(const Bytes& key, const Bytes& block8);
Bytes cipher_decrypt_block(const Bytes& key, const Bytes& block8);

/** ECB over data whose length is a multiple of 8. */
Bytes cipher_encrypt_ecb(const Bytes& key, const Bytes& data);
Bytes cipher_decrypt_ecb(const Bytes& key, const Bytes& data);

// ---------------------------------------------------------------------------
// PBOC / FMCOS padding, MAC and line encryption
// ---------------------------------------------------------------------------

/** Always append 0x80 then zeroes up to an 8-byte boundary (a full block may be added). */
Bytes pboc_pad(const Bytes& data);
/** Remove 0x80 0x00... padding. Returns nullopt if padding is malformed. */
std::optional<Bytes> pboc_unpad(const Bytes& data);

/**
 * PBOC / FMCOS MAC (manual section 11.3):
 *   - 8-byte key: CBC Single DES with the given 8-byte initial value.
 *   - 16-byte key: CBC Triple-DES EDE (Figure 9-2).
 * Input is always padded with 0x80 00...; leftmost out_len bytes are returned (default 4).
 */
Bytes pboc_mac(const Bytes& key, const Bytes& data, const Bytes& initial_value = Bytes(8, 0),
               size_t out_len = 4);

/**
 * MAC for a command APDU protected with CLA low nibble 4 (manual 11.3).
 * `lc` is the actual Lc byte sent in the APDU (i.e. data length + 4 MAC bytes).
 * `data` is the command data before the MAC (encrypted when line encryption is used).
 * `challenge` is the 4-byte (or 8-byte; first four used) GET CHALLENGE response.
 */
Bytes command_mac(const Bytes& key, uint8_t cla, uint8_t ins, uint8_t p1, uint8_t p2, uint8_t lc,
                  const Bytes& data, const Bytes& challenge);

/** PBOC data encryption (manual 11.4.1): prepend LD, pad only if needed, ECB encrypt. */
Bytes pboc_encrypt_data(const Bytes& key, const Bytes& plaintext);
/** PBOC data decryption (manual 11.4.2): ECB decrypt and strip LD. */
Bytes pboc_decrypt_data(const Bytes& key, const Bytes& ciphertext);

/** Transaction MAC with an all-zero initial value (manual transaction MAC/TAC formulas). */
Bytes transaction_mac(const Bytes& key, const Bytes& data);

// ---------------------------------------------------------------------------
// FMCOS process-key helpers
// ---------------------------------------------------------------------------

/** Encrypt a single 8-byte seed with a Single/3DES key (no padding). */
Bytes derive_key_block(const Bytes& key, const Bytes& seed8);

/** random(4) || online_seq(2) || 80 00  (load, unload, update overdraw). */
Bytes derive_process_key_online(const Bytes& key, const Bytes& random4, uint16_t online_seq);
/** random(4) || offline_seq(2) || terminal_txn_seq last two bytes (purchase, cash). */
Bytes derive_process_key_offline(const Bytes& key, const Bytes& random4, uint16_t offline_seq,
                                 uint32_t terminal_txn_seq);
/** Grey-lock temporary key: grey_key over random(4)||seq(2)||terminal_txn_seq[2..3]. */
Bytes derive_grey_temp_key(const Bytes& grey_key, const Bytes& random4, uint16_t seq,
                           uint32_t terminal_txn_seq);
/** Grey-lock process key: temp_key over terminal_random(4) || 80 00 00 00. */
Bytes derive_grey_process_key(const Bytes& temp_key, const Bytes& terminal_random4);

/** XOR left and right 8-byte halves of a 16-byte key (TAC DTK / reload-key rule). */
Bytes xor_key_halves(const Bytes& key);
/** RELOAD PIN MAC: xor halves of the reload key, then PBOC MAC over the new PIN. */
Bytes reload_pin_mac(const Bytes& reload_key, const Bytes& new_pin);

}  // namespace fmcos
