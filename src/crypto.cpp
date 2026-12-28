#include "fmcos/crypto.hpp"

#include <algorithm>
#include <cstring>
#include <stdexcept>

namespace fmcos {

namespace {

const int IP[64] = {
    58, 50, 42, 34, 26, 18, 10, 2,  60, 52, 44, 36, 28, 20, 12, 4,
    62, 54, 46, 38, 30, 22, 14, 6,  64, 56, 48, 40, 32, 24, 16, 8,
    57, 49, 41, 33, 25, 17, 9,  1,  59, 51, 43, 35, 27, 19, 11, 3,
    61, 53, 45, 37, 29, 21, 13, 5,  63, 55, 47, 39, 31, 23, 15, 7};

const int FP[64] = {
    40, 8,  48, 16, 56, 24, 64, 32, 39, 7,  47, 15, 55, 23, 63, 31,
    38, 6,  46, 14, 54, 22, 62, 30, 37, 5,  45, 13, 53, 21, 61, 29,
    36, 4,  44, 12, 52, 20, 60, 28, 35, 3,  43, 11, 51, 19, 59, 27,
    34, 2,  42, 10, 50, 18, 58, 26, 33, 1,  41, 9,  49, 17, 57, 25};

const int E_TABLE[48] = {
    32, 1,  2,  3,  4,  5,  4,  5,  6,  7,  8,  9,  8,  9,  10, 11,
    12, 13, 12, 13, 14, 15, 16, 17, 16, 17, 18, 19, 20, 21, 20, 21,
    22, 23, 24, 25, 24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32, 1};

const int P_TABLE[32] = {
    16, 7, 20, 21, 29, 12, 28, 17, 1,  15, 23, 26, 5,  18, 31, 10,
    2,  8, 24, 14, 32, 27, 3,  9,  19, 13, 30, 6,  22, 11, 4,  25};

const int PC1[56] = {
    57, 49, 41, 33, 25, 17, 9,  1,  58, 50, 42, 34, 26, 18, 10, 2,  59, 51, 43, 35, 27,
    19, 11, 3,  60, 52, 44, 36, 63, 55, 47, 39, 31, 23, 15, 7,  62, 54, 46, 38, 30, 22,
    14, 6,  61, 53, 45, 37, 29, 21, 13, 5,  28, 20, 12, 4};

const int PC2[48] = {
    14, 17, 11, 24, 1,  5,  3,  28, 15, 6,  21, 10, 23, 19, 12, 4,
    26, 8,  16, 7,  27, 20, 13, 2,  41, 52, 31, 37, 47, 55, 30, 40,
    51, 45, 33, 48, 44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32};

const int SHIFTS[16] = {1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1};

const uint8_t SBOX[8][4][16] = {
    {{14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7},
     {0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8},
     {4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0},
     {15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13}},
    {{15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10},
     {3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5},
     {0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15},
     {13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9}},
    {{10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8},
     {13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1},
     {13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7},
     {1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12}},
    {{7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15},
     {13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9},
     {10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4},
     {3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14}},
    {{2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9},
     {14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6},
     {4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14},
     {11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3}},
    {{12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11},
     {10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8},
     {9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6},
     {4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13}},
    {{4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1},
     {13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6},
     {1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2},
     {6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12}},
    {{13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7},
     {1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2},
     {7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8},
     {2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11}}};

uint64_t load_be64(const uint8_t* p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v = (v << 8) | p[i];
    return v;
}

void store_be64(uint64_t v, uint8_t* p) {
    for (int i = 7; i >= 0; --i) {
        p[i] = static_cast<uint8_t>(v & 0xFF);
        v >>= 8;
    }
}

uint64_t permute(uint64_t input, int in_bits, const int* table, int out_bits) {
    uint64_t out = 0;
    for (int i = 0; i < out_bits; ++i) {
        uint64_t bit = (input >> (in_bits - table[i])) & 1ULL;
        out = (out << 1) | bit;
    }
    return out;
}

uint64_t rotate_left_28(uint64_t value, int n) {
    const uint64_t mask = (1ULL << 28) - 1;
    value &= mask;
    return ((value << n) | (value >> (28 - n))) & mask;
}

void des_subkeys(const Bytes& key8, uint64_t subkeys[16]) {
    if (key8.size() != 8) throw std::invalid_argument("DES key must be 8 bytes");
    uint64_t key = load_be64(key8.data());
    uint64_t k56 = permute(key, 64, PC1, 56);
    uint64_t c = (k56 >> 28) & ((1ULL << 28) - 1);
    uint64_t d = k56 & ((1ULL << 28) - 1);
    for (int round = 0; round < 16; ++round) {
        c = rotate_left_28(c, SHIFTS[round]);
        d = rotate_left_28(d, SHIFTS[round]);
        uint64_t cd = (c << 28) | d;
        subkeys[round] = permute(cd, 56, PC2, 48);
    }
}

uint64_t des_crypt_block(uint64_t block, const uint64_t subkeys[16]) {
    uint64_t ip = permute(block, 64, IP, 64);
    uint32_t left = static_cast<uint32_t>(ip >> 32);
    uint32_t right = static_cast<uint32_t>(ip & 0xFFFFFFFFULL);

    for (int round = 0; round < 16; ++round) {
        uint64_t expanded = permute(right, 32, E_TABLE, 48) ^ subkeys[round];
        uint32_t substituted = 0;
        for (int box = 0; box < 8; ++box) {
            uint8_t six = static_cast<uint8_t>((expanded >> (42 - box * 6)) & 0x3F);
            int row = ((six & 0x20) >> 4) | (six & 0x01);
            int col = (six >> 1) & 0x0F;
            substituted = (substituted << 4) | SBOX[box][row][col];
        }
        uint32_t f = static_cast<uint32_t>(permute(substituted, 32, P_TABLE, 32));
        uint32_t next_left = right;
        uint32_t next_right = left ^ f;
        left = next_left;
        right = next_right;
    }
    uint64_t preoutput = (static_cast<uint64_t>(right) << 32) | left;
    return permute(preoutput, 64, FP, 64);
}

Bytes block_to_bytes(uint64_t value) {
    Bytes out(8);
    store_be64(value, out.data());
    return out;
}

uint64_t bytes_to_block(const Bytes& block) {
    if (block.size() != 8) throw std::invalid_argument("block must be 8 bytes");
    return load_be64(block.data());
}

}  // namespace

Bytes des_encrypt_block(const Bytes& key8, const Bytes& block8) {
    uint64_t subkeys[16];
    des_subkeys(key8, subkeys);
    return block_to_bytes(des_crypt_block(bytes_to_block(block8), subkeys));
}

Bytes des_decrypt_block(const Bytes& key8, const Bytes& block8) {
    uint64_t subkeys[16];
    des_subkeys(key8, subkeys);
    uint64_t reversed[16];
    for (int i = 0; i < 16; ++i) reversed[i] = subkeys[15 - i];
    return block_to_bytes(des_crypt_block(bytes_to_block(block8), reversed));
}

static void validate_cipher_key(const Bytes& key) {
    if (key.size() != 8 && key.size() != 16 && key.size() != 24) {
        throw std::invalid_argument("DES key must be 8, 16 or 24 bytes");
    }
}

Bytes cipher_encrypt_block(const Bytes& key, const Bytes& block8) {
    validate_cipher_key(key);
    if (key.size() == 8) return des_encrypt_block(key, block8);
    Bytes k1(key.begin(), key.begin() + 8);
    Bytes k2(key.begin() + 8, key.begin() + 16);
    Bytes k3 = key.size() == 24 ? Bytes(key.begin() + 16, key.begin() + 24) : k1;
    Bytes out = des_encrypt_block(k1, block8);
    out = des_decrypt_block(k2, out);
    return des_encrypt_block(k3, out);
}

Bytes cipher_decrypt_block(const Bytes& key, const Bytes& block8) {
    validate_cipher_key(key);
    if (key.size() == 8) return des_decrypt_block(key, block8);
    Bytes k1(key.begin(), key.begin() + 8);
    Bytes k2(key.begin() + 8, key.begin() + 16);
    Bytes k3 = key.size() == 24 ? Bytes(key.begin() + 16, key.begin() + 24) : k1;
    Bytes out = des_decrypt_block(k3, block8);
    out = des_encrypt_block(k2, out);
    return des_decrypt_block(k1, out);
}

Bytes cipher_encrypt_ecb(const Bytes& key, const Bytes& data) {
    validate_cipher_key(key);
    if (data.size() % 8 != 0) throw std::invalid_argument("ECB input must be a multiple of 8 bytes");
    Bytes out;
    out.reserve(data.size());
    for (size_t i = 0; i < data.size(); i += 8) {
        Bytes block(data.begin() + static_cast<std::ptrdiff_t>(i),
                    data.begin() + static_cast<std::ptrdiff_t>(i + 8));
        Bytes enc = cipher_encrypt_block(key, block);
        out.insert(out.end(), enc.begin(), enc.end());
    }
    return out;
}

Bytes cipher_decrypt_ecb(const Bytes& key, const Bytes& data) {
    validate_cipher_key(key);
    if (data.size() % 8 != 0) throw std::invalid_argument("ECB input must be a multiple of 8 bytes");
    Bytes out;
    out.reserve(data.size());
    for (size_t i = 0; i < data.size(); i += 8) {
        Bytes block(data.begin() + static_cast<std::ptrdiff_t>(i),
                    data.begin() + static_cast<std::ptrdiff_t>(i + 8));
        Bytes dec = cipher_decrypt_block(key, block);
        out.insert(out.end(), dec.begin(), dec.end());
    }
    return out;
}

Bytes pboc_pad(const Bytes& data) {
    Bytes out = data;
    out.push_back(0x80);
    while (out.size() % 8 != 0) out.push_back(0x00);
    return out;
}

std::optional<Bytes> pboc_unpad(const Bytes& data) {
    if (data.empty() || data.size() % 8 != 0) return std::nullopt;
    for (size_t i = data.size(); i > 0; --i) {
        uint8_t b = data[i - 1];
        if (b == 0x80) return Bytes(data.begin(), data.begin() + static_cast<std::ptrdiff_t>(i - 1));
        if (b != 0x00) return std::nullopt;
    }
    return std::nullopt;
}

Bytes pboc_mac(const Bytes& key, const Bytes& data, const Bytes& initial_value, size_t out_len) {
    validate_cipher_key(key);
    Bytes init = initial_value;
    if (init.empty()) init.assign(8, 0);
    if (init.size() != 8) throw std::invalid_argument("MAC initial value must be 8 bytes");
    if (out_len > 8) throw std::invalid_argument("MAC output length cannot exceed 8 bytes");
    Bytes padded = pboc_pad(data);
    Bytes chain = init;
    for (size_t i = 0; i < padded.size(); i += 8) {
        Bytes block(8);
        for (size_t j = 0; j < 8; ++j) block[j] = static_cast<uint8_t>(padded[i + j] ^ chain[j]);
        chain = cipher_encrypt_block(key, block);
    }
    return Bytes(chain.begin(), chain.begin() + static_cast<std::ptrdiff_t>(out_len));
}

Bytes command_mac(const Bytes& key, uint8_t cla, uint8_t ins, uint8_t p1, uint8_t p2, uint8_t lc,
                  const Bytes& data, const Bytes& challenge) {
    if (challenge.size() < 4) throw std::invalid_argument("challenge must contain at least 4 bytes");
    Bytes init(8, 0);
    std::copy(challenge.begin(), challenge.begin() + 4, init.begin());
    Bytes input;
    input.reserve(5 + data.size());
    input.push_back(static_cast<uint8_t>((cla & 0xF0) | 0x04));
    input.push_back(ins);
    input.push_back(p1);
    input.push_back(p2);
    input.push_back(lc);
    input.insert(input.end(), data.begin(), data.end());
    return pboc_mac(key, input, init, 4);
}

Bytes pboc_encrypt_data(const Bytes& key, const Bytes& plaintext) {
    validate_cipher_key(key);
    if (plaintext.size() > 255) throw std::invalid_argument("PBOC data length exceeds one-byte LD");
    Bytes data;
    data.reserve(plaintext.size() + 8);
    data.push_back(static_cast<uint8_t>(plaintext.size()));
    data.insert(data.end(), plaintext.begin(), plaintext.end());
    if (data.size() % 8 != 0) {
        data.push_back(0x80);
        while (data.size() % 8 != 0) data.push_back(0x00);
    }
    return cipher_encrypt_ecb(key, data);
}

Bytes pboc_decrypt_data(const Bytes& key, const Bytes& ciphertext) {
    validate_cipher_key(key);
    if (ciphertext.empty() || ciphertext.size() % 8 != 0) {
        throw std::invalid_argument("PBOC ciphertext must be a non-empty multiple of 8 bytes");
    }
    Bytes plain = cipher_decrypt_ecb(key, ciphertext);
    size_t len = plain[0];
    if (len + 1 > plain.size()) throw std::runtime_error("invalid PBOC LD in decrypted data");
    return Bytes(plain.begin() + 1, plain.begin() + static_cast<std::ptrdiff_t>(len + 1));
}

Bytes transaction_mac(const Bytes& key, const Bytes& data) {
    return pboc_mac(key, data, Bytes(8, 0), 4);
}

Bytes derive_key_block(const Bytes& key, const Bytes& seed8) {
    validate_cipher_key(key);
    if (seed8.size() != 8) throw std::invalid_argument("process-key seed must be 8 bytes");
    return cipher_encrypt_block(key, seed8);
}

Bytes derive_process_key_online(const Bytes& key, const Bytes& random4, uint16_t online_seq) {
    if (random4.size() < 4) throw std::invalid_argument("random must contain 4 bytes");
    Bytes seed;
    seed.reserve(8);
    seed.insert(seed.end(), random4.begin(), random4.begin() + 4);
    seed.push_back(static_cast<uint8_t>(online_seq >> 8));
    seed.push_back(static_cast<uint8_t>(online_seq & 0xFF));
    seed.push_back(0x80);
    seed.push_back(0x00);
    return derive_key_block(key, seed);
}

Bytes derive_process_key_offline(const Bytes& key, const Bytes& random4, uint16_t offline_seq,
                                 uint32_t terminal_txn_seq) {
    if (random4.size() < 4) throw std::invalid_argument("random must contain 4 bytes");
    Bytes seed;
    seed.reserve(8);
    seed.insert(seed.end(), random4.begin(), random4.begin() + 4);
    seed.push_back(static_cast<uint8_t>(offline_seq >> 8));
    seed.push_back(static_cast<uint8_t>(offline_seq & 0xFF));
    seed.push_back(static_cast<uint8_t>((terminal_txn_seq >> 8) & 0xFF));
    seed.push_back(static_cast<uint8_t>(terminal_txn_seq & 0xFF));
    return derive_key_block(key, seed);
}

Bytes derive_grey_temp_key(const Bytes& grey_key, const Bytes& random4, uint16_t seq,
                           uint32_t terminal_txn_seq) {
    return derive_process_key_offline(grey_key, random4, seq, terminal_txn_seq);
}

Bytes derive_grey_process_key(const Bytes& temp_key, const Bytes& terminal_random4) {
    if (terminal_random4.size() < 4) throw std::invalid_argument("terminal random must contain 4 bytes");
    Bytes seed;
    seed.reserve(8);
    seed.insert(seed.end(), terminal_random4.begin(), terminal_random4.begin() + 4);
    seed.insert(seed.end(), {0x80, 0x00, 0x00, 0x00});
    return derive_key_block(temp_key, seed);
}

Bytes xor_key_halves(const Bytes& key) {
    if (key.size() < 16) {
        if (key.size() == 8) return key;
        throw std::invalid_argument("key must be 8 or 16 bytes for halving");
    }
    Bytes out(8, 0);
    for (size_t i = 0; i < 8; ++i) out[i] = static_cast<uint8_t>(key[i] ^ key[8 + i]);
    return out;
}

Bytes reload_pin_mac(const Bytes& reload_key, const Bytes& new_pin) {
    return transaction_mac(xor_key_halves(reload_key), new_pin);
}

}  // namespace fmcos
