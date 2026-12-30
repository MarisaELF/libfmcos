#include "fmcos/commands.hpp"
#include "fmcos/crypto.hpp"
#include "fmcos/highlevel.hpp"
#include "fmcos/mock.hpp"
#include "fmcos/pcsc.hpp"
#include "fmcos/pn532.hpp"
#include "fmcos/transport.hpp"
#include "fmcos/types.hpp"

#include <iostream>
#include <sstream>
#include <string>

using namespace fmcos;

namespace {

int g_failures = 0;
int g_checks = 0;

#define CHECK(cond)                                                                      \
    do {                                                                                 \
        ++g_checks;                                                                      \
        if (!(cond)) {                                                                   \
            std::cerr << "FAIL " << __FILE__ << ":" << __LINE__ << "  " << #cond << "\n"; \
            ++g_failures;                                                                \
        }                                                                                \
    } while (0)

#define CHECK_EQ(a, b)                                                                   \
    do {                                                                                 \
        ++g_checks;                                                                      \
        auto va = (a);                                                                   \
        auto vb = (b);                                                                   \
        if (!(va == vb)) {                                                               \
            std::cerr << "FAIL " << __FILE__ << ":" << __LINE__ << "  " << #a << " == "   \
                      << #b << " (" << va << " vs " << vb << ")\n";                      \
            ++g_failures;                                                                \
        }                                                                                \
    } while (0)

Bytes demo_key(uint8_t id) {
    switch (id) {
        case 0x00: return from_hex("0102030405060708");
        case 0x01: return from_hex("1111111111111111");
        case 0x02: return from_hex("2222222222222222");
        case 0x03: return from_hex("3333333333333333");
        case 0x04: return from_hex("4444444444444444");
        case 0x05: return from_hex("5555555555555555");
        case 0x06: return from_hex("6666666666666666");
        case 0x07: return from_hex("8888888888888888");
        default: return Bytes(8, 0);
    }
}

void test_crypto() {
    // Classic DES test vector.
    Bytes key = from_hex("133457799BBCDFF1");
    Bytes pt = from_hex("0123456789ABCDEF");
    Bytes ct = des_encrypt_block(key, pt);
    CHECK_EQ(to_hex(ct), std::string("85e813540f0ab405"));
    CHECK(des_decrypt_block(key, ct) == pt);

    // Manual 7.1 external authenticate example: key 0102030405060708,
    // random BB83BFF3 padded with zeros -> 74 B0 04 7D D6 81 D9 6C.
    Bytes auth_key = from_hex("0102030405060708");
    Bytes random = from_hex("BB83BFF3");
    random.resize(8, 0);
    CHECK_EQ(to_hex(cipher_encrypt_block(auth_key, random)),
             std::string("74b0047dd681d96c"));

    // Manual 7.3 internal auth MAC example: key 1122334455667788 over
    // 0102030405060708 -> A8 2A 8C EB.
    CHECK_EQ(to_hex(transaction_mac(from_hex("1122334455667788"),
                                    from_hex("0102030405060708"))),
             std::string("a82a8ceb"));

    // 3DES EDE roundtrip.
    Bytes k3 = from_hex("0123456789ABCDEF23456789ABCDEF010123456789ABCDEF");
    Bytes enc = cipher_encrypt_block(k3, pt);
    CHECK(cipher_decrypt_block(k3, enc) == pt);
    CHECK(enc != des_encrypt_block(from_hex("0123456789ABCDEF"), pt));

    // Padding and data encryption.
    CHECK(pboc_pad({}).size() == 8);
    CHECK(pboc_pad(Bytes(7, 0x11)).size() == 8);
    CHECK(pboc_pad(Bytes(8, 0x11)).size() == 16);
    for (size_t len = 0; len <= 24; ++len) {
        Bytes data(len);
        for (size_t i = 0; i < len; ++i) data[i] = static_cast<uint8_t>(i + 1);
        Bytes padded = pboc_pad(data);
        CHECK(padded.size() % 8 == 0);
        auto un = pboc_unpad(padded);
        CHECK(un.has_value() && *un == data);
        Bytes cipher = pboc_encrypt_data(auth_key, data);
        CHECK(cipher.size() % 8 == 0);
        CHECK(pboc_decrypt_data(auth_key, cipher) == data);
    }

    // Process key helpers.
    Bytes rnd = from_hex("01020304");
    Bytes pk = derive_process_key_online(k3, rnd, 0x1234);
    CHECK(pk == cipher_encrypt_block(k3, from_hex("0102030412348000")));
    Bytes pk2 = derive_process_key_offline(k3, rnd, 0x1234, 0xAABBCCDD);
    CHECK(pk2 == cipher_encrypt_block(k3, from_hex("010203041234CCDD")));
    Bytes temp = derive_grey_temp_key(auth_key, rnd, 1, 0x11223344);
    Bytes gp = derive_grey_process_key(temp, rnd);
    CHECK(gp.size() >= 8);
    CHECK(xor_key_halves(from_hex("01020304050607081112131415161718")) ==
          from_hex("1010101010101010"));
}

void test_types() {
    CHECK(from_hex("01 02:0a-ff") == Bytes({0x01, 0x02, 0x0a, 0xff}));
    CHECK(!try_from_hex("xyz").has_value());
    CHECK_EQ(to_hex(from_hex("0102"), true, true), std::string("01 02"));
    CHECK(be16(0x1234) == Bytes({0x12, 0x34}));
    CHECK(be24(0x123456) == Bytes({0x12, 0x34, 0x56}));
    CHECK(be32(0x12345678) == Bytes({0x12, 0x34, 0x56, 0x78}));
    CHECK_EQ(read_be16(be16(0xABCD).data()), 0xABCD);
    CHECK_EQ(read_be24(be24(0xABCDEF).data()), 0xABCDEFu);
    CHECK_EQ(read_be32(be32(0x12345678).data()), 0x12345678u);
    CHECK(bcd_date(2026, 12, 28) == from_hex("20261228"));
    CHECK(bcd_time(9, 5, 7) == from_hex("090507"));
    CHECK_EQ(bytes_to_string(string_to_bytes("A00000000386980701")),
             std::string("A00000000386980701"));

    ApduResponse r = parse_response(from_hex("0102039000"));
    CHECK(r.ok());
    CHECK(r.data == from_hex("010203"));
    CHECK_EQ(r.sw(), 0x9000);
    ApduResponse v = parse_response(from_hex("63C2"));
    CHECK(v.verify_failed());
    CHECK_EQ(v.remaining_tries(), 2);
    ApduResponse c = parse_response(from_hex("6C10"));
    CHECK(c.corrected_le().has_value());
    CHECK_EQ(*c.corrected_le(), 0x10);
    CHECK_EQ(status_word_name(0x9302), std::string("MAC 错误"));

    // TLV parsing with nested A5/88 and 9F0C.
    Bytes body = from_hex("8409A00000000386980701A503880101");
    Bytes tlvs_raw;
    tlvs_raw.push_back(0x6F);
    tlvs_raw.push_back(static_cast<uint8_t>(body.size()));
    tlvs_raw.insert(tlvs_raw.end(), body.begin(), body.end());
    auto tlvs = parse_tlv(tlvs_raw);
    CHECK(tlvs.size() == 1);
    CHECK_EQ(tlvs[0].tag, 0x6Fu);
    auto name = find_tlv_value(tlvs, 0x84);
    CHECK(name.has_value() && *name == from_hex("A00000000386980701"));
    auto a5 = find_tlv(tlvs, 0xA5);
    CHECK(a5 != nullptr && find_tlv_value(a5->children, 0x88).has_value());

    // Long-form TLV tag/value.
    Bytes lv = from_hex("9F0C020101");
    auto lt = parse_tlv(lv);
    CHECK(lt.size() == 1 && lt[0].tag == 0x9F0C && lt[0].value == from_hex("0101"));
}

void test_transport() {
    CHECK(build_apdu(0x00, 0x84, 0x00, 0x00, {}, 0x04) ==
          from_hex("0084000004"));
    CHECK(build_apdu(0x00, 0x82, 0x00, 0x01, from_hex("11223344")) ==
          from_hex("008200010411223344"));
    CHECK(build_apdu_lc(0x80, 0x0E, 0x00, 0x00, {}) == from_hex("800E000000"));

    bool trace_out = false;
    bool trace_in = false;
    Card card([&](const Bytes& apdu) {
        trace_out = (apdu == from_hex("00A40000023F00"));
        return from_hex("9000");
    });
    card.set_trace([&](bool outgoing, const Bytes& apdu) {
        if (!outgoing) trace_in = (apdu == from_hex("9000"));
    });
    auto resp = card.send(0x00, 0xA4, 0x00, 0x00, from_hex("3F00"));
    CHECK(resp.ok());
    CHECK(trace_out);
    CHECK(trace_in);
    card.clear_trace();
}

void test_mock_basic_and_navigation() {
    MockCard mock;
    mock.install_demo();
    Card card(mock.transport());

    // SELECT MF and by name.
    auto mf = select_mf(card);
    CHECK(mf.ok());
    CHECK(mf.has_fci);
    CHECK_EQ(bytes_to_string(mf.df_name), std::string("1PAY.SYS.DDF01"));

    auto adf = select_file_id(card, MockCard::DEMO_ADF_FID);
    CHECK(adf.ok());
    CHECK(adf.has_fci);
    CHECK(adf.df_name == from_hex("A00000000386980701"));
    CHECK(adf.dir_sfi.has_value());

    auto by_name = select_by_name(card, from_hex("A00000000386980701"));
    CHECK(by_name.ok() && by_name.has_fci);

    auto missing = select_file_id(card, 0x1234);
    CHECK_EQ(missing.sw(), 0x6A82);

    // External authentication with key auto-flow.
    auto auth = external_authenticate_with_key(card, 0x00, demo_key(0x00));
    CHECK(auth.success());
    // Wrong key fails and decrements retries.
    auto bad = external_authenticate_with_key(card, 0x00, from_hex("0000000000000000"));
    CHECK(!bad.success());
    CHECK(bad.authenticate.verify_failed());

    // Read/update binary in demo file 0015.
    CHECK(select_file_id(card, 0x0015).ok());
    CHECK(update_binary(card, 0, from_hex("A1B2C3D4")).ok());
    auto rb = read_binary(card, 0, 4);
    CHECK(rb.ok());
    CHECK(rb.value == from_hex("A1B2C3D4"));
    // Default Le=0 reads all remaining bytes.
    CHECK(select_mf(card).ok());
    CHECK(select_file_id(card, MockCard::DEMO_ADF_FID).ok());
    CHECK(select_file_id(card, 0x0015).ok());
    // update offset 2
    CHECK(update_binary(card, 2, from_hex("5566")).ok());
    auto rb2 = read_binary(card, 0, 0);
    CHECK(rb2.ok());
    CHECK(rb2.value.size() == 32);
    CHECK(rb2.value[0] == 0xA1 && rb2.value[2] == 0x55 && rb2.value[3] == 0x66);

    // Internal auth (mock encrypt) and get challenge length.
    CHECK(select_mf(card).ok());
    CHECK(select_by_name(card, from_hex("A00000000386980701")).ok());
    auto chal = get_challenge(card);
    CHECK(chal.ok() && chal.random.size() == 4);
    auto ia = internal_authenticate(card, InternalAuthMode::Encrypt, 0x00,
                                    from_hex("0102030405060708"));
    CHECK(ia.ok() && ia.result == cipher_encrypt_block(demo_key(0x00),
                                                       from_hex("0102030405060708")));

    // Create a variable record file 0020 and exercise record commands.
    auto cr = create_record_file(card, 0x0020, FileType::VariableRecord, 0, 0, 0xFF, 0xFF);
    CHECK(cr.ok());
    CHECK(select_file_id(card, 0x0020).ok());
    CHECK(append_record(card, from_hex("AA0111")).ok());
    CHECK(append_record(card, from_hex("BB022233")).ok());
    auto rr = read_record(card, 0x01, 0, RecordReadMode::ByRecordNumber, 0x20);
    CHECK(rr.ok());
    CHECK(rr.record.size() >= 3 && rr.record[0] == 0xAA);
    CHECK(update_record(card, 0x01, 0, RecordSearchMode::RecordNumber,
                        from_hex("AA0999"))
              .ok());
    auto rr2 = read_record(card, 0x01, 0, RecordReadMode::ByRecordNumber, 0x20);
    CHECK(rr2.ok() && rr2.record[0] == 0xAA && rr2.record[2] == 0x99);

    // Create binary file with INS alternate update (D0) and read.
    CHECK(select_by_name(card, from_hex("A00000000386980701")).ok());
    CHECK(create_binary_file(card, 0x0021, 8, 0xFF, 0xFF).ok());
    CHECK(select_file_id(card, 0x0021).ok());
    CHECK(update_binary(card, 0, from_hex("01020304"), std::nullopt, {}, true).ok());
    CHECK(read_binary(card, 0, 4).value == from_hex("01020304"));

    // Create nested DF and erase it.
    CHECK(select_by_name(card, from_hex("A00000000386980701")).ok());
    CHECK(create_df(card, 0x3F10, 0x100, 0xFF, 0xFF, 0x00,
                    string_to_bytes("NEWDF.01"))
              .ok());
    CHECK(select_file_id(card, 0x3F10).ok());
    CHECK(create_binary_file(card, 0x0005, 4, 0xFF, 0xFF).ok());
    CHECK(erase_df(card).ok());
    CHECK_EQ(select_file_id(card, 0x0005).sw(), 0x6A82);
}

void test_pin_and_keys() {
    MockCard mock;
    mock.install_demo();
    Card card(mock.transport());
    CHECK(select_by_name(card, from_hex("A00000000386980701")).ok());

    // PIN key id 0x08, demo PIN "123456" stored as packed BCD 12 34 56.
    CHECK(verify_pin(card, 0x08, from_hex("123456")).ok());
    auto bad = verify_pin(card, 0x08, from_hex("000000"));
    CHECK(bad.verify_failed());
    CHECK_EQ(bad.remaining_tries(), 2);
    CHECK(verify_pin(card, 0x08, from_hex("123456")).ok());

    // Change PIN.
    CHECK(change_pin(card, 0x08, from_hex("123456"), from_hex("654321")).ok());
    CHECK_EQ(verify_pin(card, 0x08, from_hex("123456")).sw(), 0x63C2);
    CHECK(verify_pin(card, 0x08, from_hex("654321")).ok());

    // Reload PIN (auto MAC with reload key id 0x06).
    auto reload = reload_pin_auto(card, 0x08, from_hex("111111"), demo_key(0x06));
    CHECK(reload.ok());
    CHECK(verify_pin(card, 0x08, from_hex("111111")).ok());

    // PIN unblock using line protection key id 0x07 and a challenge.
    CHECK(select_by_name(card, from_hex("A00000000386980701")).ok());
    auto ch = get_challenge(card);
    CHECK(ch.ok());
    auto unblock = pin_unblock_auto(card, 0x08, from_hex("222222"), demo_key(0x07),
                                    ch.random);
    CHECK(unblock.ok());
    CHECK(verify_pin(card, 0x08, from_hex("222222")).ok());

    // WRITE KEY payload layout depends on key type: CASE1 symmetric keys
    // (load/purchase/unload/...) use key version + algorithm, not state/counter.
    {
        KeyRecord lr;
        lr.type = 0x3F;
        lr.usage_rights = 0xF0;
        lr.change_rights = 0xFA;
        lr.key_version = 0x05;
        lr.algorithm_id = 0x01;
        lr.next_state = 0xAA;
        lr.error_counter = 0x33;
        lr.key = from_hex("FFFFFFFFFFFFFFFF");
        CHECK(is_version_algorithm_key_type(0x3F));
        CHECK(is_version_algorithm_key_type(0x7F));
        CHECK(!is_version_algorithm_key_type(0x39));
        CHECK_EQ(to_hex(encode_key_record(lr)),
                 std::string("3ff0fa0501ffffffffffffffff"));
    }

    // Add a new key, authenticate against it, then update it.
    KeyRecord rec;
    rec.type = 0x39;
    rec.usage_rights = 0xF0;
    rec.change_rights = 0xFF;
    rec.next_state = 0x00;
    rec.error_counter = 0x33;
    rec.key = from_hex("A1A2A3A4A5A6A7A8");
    CHECK(add_key(card, 0x20, rec).ok());
    auto auth = external_authenticate_with_key(card, 0x20, rec.key);
    CHECK(auth.success());
    rec.key = from_hex("B1B2B3B4B5B6B7B8");
    CHECK(update_key(card, 0x20, rec).ok());
    CHECK(external_authenticate_with_key(card, 0x20, rec.key).success());

    // Application block and unblock.
    auto ch2 = get_challenge(card);
    CHECK(application_block_auto(card, false, demo_key(0x07), ch2.random).ok());
    CHECK(mock.application_locked());
    auto ch3 = get_challenge(card);
    CHECK(application_unblock_auto(card, demo_key(0x07), ch3.random).ok());
    // Card block is permanent: every subsequent command returns 6A81.
    auto ch4 = get_challenge(card);
    CHECK(card_block_auto(card, demo_key(0x07), ch4.random).ok());
    CHECK(mock.card_blocked());
    CHECK_EQ(get_challenge(card).sw(), 0x6A81);
}

void test_line_protection() {
    MockCard mock;
    mock.install_demo();
    Card card(mock.transport());
    CHECK(select_by_name(card, from_hex("A00000000386980701")).ok());
    CHECK(create_binary_file(card, 0x0022, 16, 0xFF, 0xFF,
                             FILE_FLAG_LINE_MAC | FILE_FLAG_LINE_ENCRYPT)
              .ok());
    CHECK(select_file_id(card, 0x0022).ok());

    auto ch = get_challenge(card);
    CHECK(ch.ok());

    LineProtection lp;
    lp.enabled = true;
    lp.encrypt = true;
    lp.key = from_hex("8888888888888888");
    lp.challenge = ch.random;

    CHECK(update_binary(card, 0, from_hex("DEADBEEF"), std::nullopt, lp).ok());
    auto rb = read_binary(card, 0, 4, std::nullopt, lp);
    CHECK(rb.ok());
    CHECK(rb.value == from_hex("DEADBEEF"));
    CHECK(rb.mac.size() == 4);
}

void test_template_layout_and_duplicate_key_ids() {
    MockCard mock;
    mock.reset();
    Card card(mock.transport());

    CHECK(select_mf(card).ok());
    CHECK(create_df(card, 0x3F01, 0x2000, 0xFA, 0xFA, 0x00,
                    from_hex("A00000000386980701"))
              .ok());
    CHECK(select_by_name(card, from_hex("A00000000386980701")).ok());
    CHECK(create_key_file(card, 0x0010, 512, 0x81, 0xFA).ok());

    KeyRecord admin;
    admin.type = 0x39;
    admin.usage_rights = 0xF0;
    admin.change_rights = 0xFA;
    admin.next_state = 0xAA;
    admin.error_counter = 0x88;
    admin.key = from_hex("0011223344556677");
    CHECK(add_key(card, 0x00, admin).ok());
    CHECK(select_by_name(card, from_hex("A00000000386980701")).ok());
    CHECK(external_authenticate_with_key(card, 0x00, admin.key).success());

    // All three keys legitimately share id 00 but have different types.
    KeyRecord load;
    load.type = 0x3F;
    load.usage_rights = 0xF0;
    load.change_rights = 0xFA;
    load.key_version = 0x01;
    load.algorithm_id = 0x01;
    load.key = from_hex("1111111111111111");
    CHECK(add_key(card, 0x01, load).ok());

    KeyRecord line;
    line.type = 0x36;
    line.usage_rights = 0xF0;
    line.change_rights = 0xFA;
    line.next_state = 0xFF;
    line.error_counter = 0x55;
    line.key = from_hex("8888888888888888");
    CHECK(add_key(card, 0x00, line).ok());

    // Before adding PIN 00/3A, VERIFY PIN id 00 must not fall back to the
    // external-auth key 39/00 sharing the same id.
    CHECK(select_by_name(card, from_hex("A00000000386980701")).ok());
    CHECK_EQ(verify_pin(card, 0x00, from_hex("123456")).sw(), 0x6A88);

    KeyRecord pin;
    pin.type = 0x3A;
    pin.usage_rights = 0xF0;
    pin.change_rights = 0xEF;
    pin.next_state = 0x01;
    pin.error_counter = 0x55;
    pin.key = from_hex("123456");
    CHECK(add_key(card, 0x00, pin).ok());

    CHECK(create_record_file(card, 0x0018, FileType::CyclicRecord, 10, 23, 0xF1, 0xEF).ok());
    CHECK(create_wallet_file(card, 0x0001, 0x00, 0x18).ok());
    CHECK(create_wallet_file(card, 0x0002, 0x00, 0x18).ok());
    CHECK(select_by_name(card, from_hex("A00000000386980701")).ok());
    CHECK(verify_pin(card, 0x00, from_hex("123456")).ok());

    LoadTransactionRequest req;
    req.wallet = WalletType::ED;
    req.key_id = 0x01;
    req.amount = 1000;
    req.terminal_id = from_hex("010203040506");
    req.host_date = bcd_date(2026, 12, 30);
    req.host_time = bcd_time(10, 0, 0);
    req.key = from_hex("1111111111111111");
    req.pin_key_id = 0x00;
    req.pin = from_hex("123456");
    auto res = perform_load_transaction(card, req);
    CHECK(res.success);
    CHECK(res.mac1_verified);
    CHECK_EQ(mock.wallet_balance(0x0001), 1000u);
}

void test_transactions() {
    MockCard mock;
    mock.install_demo();
    Card card(mock.transport());
    CHECK(select_by_name(card, from_hex("A00000000386980701")).ok());

    Bytes terminal = from_hex("010203040506");
    Bytes date = bcd_date(2026, 12, 28);
    Bytes time = bcd_time(12, 34, 56);

    // ---- LOAD (ED) ----
    {
        LoadTransactionRequest req;
        req.wallet = WalletType::ED;
        req.key_id = 0x01;
        req.amount = 500;
        req.terminal_id = terminal;
        req.host_date = date;
        req.host_time = time;
        req.key = demo_key(0x01);
        auto res = perform_load_transaction(card, req);
        CHECK(res.success);
        CHECK(res.mac1_verified);
        CHECK_EQ(mock.wallet_balance(0x0001), 10500u);
        CHECK(res.credit.tac.size() == 4);
    }
    // ---- LOAD with optional PIN verification ----
    {
        LoadTransactionRequest req;
        req.wallet = WalletType::ED;
        req.key_id = 0x01;
        req.amount = 100;
        req.terminal_id = terminal;
        req.host_date = date;
        req.host_time = time;
        req.key = demo_key(0x01);
        req.pin_key_id = 0x08;
        req.pin = string_to_bytes("wrong!");
        auto bad = perform_load_transaction(card, req);
        CHECK(!bad.success);
        CHECK(bad.error.find("VERIFY PIN") != std::string::npos);
        CHECK_EQ(mock.wallet_balance(0x0001), 10500u);

        req.pin = from_hex("123456");
        auto ok = perform_load_transaction(card, req);
        CHECK(ok.success && ok.mac1_verified);
        CHECK_EQ(mock.wallet_balance(0x0001), 10600u);
    }
    // ---- LOAD (EP) ----
    {
        LoadTransactionRequest req;
        req.wallet = WalletType::EP;
        req.key_id = 0x01;
        req.amount = 250;
        req.terminal_id = terminal;
        req.host_date = date;
        req.host_time = time;
        req.key = demo_key(0x01);
        auto res = perform_load_transaction(card, req);
        CHECK(res.success && res.mac1_verified);
        CHECK_EQ(mock.wallet_balance(0x0002), 5250u);
    }

    // ---- PURCHASE (ED) ----
    {
        PurchaseTransactionRequest req;
        req.wallet = WalletType::ED;
        req.key_id = 0x02;
        req.amount = 300;
        req.terminal_id = terminal;
        req.terminal_txn_seq = 0x00010002;
        req.terminal_date = date;
        req.terminal_time = time;
        req.key = demo_key(0x02);
        auto res = perform_purchase_transaction(card, req);
        CHECK(res.success && res.mac2_verified);
        CHECK_EQ(mock.wallet_balance(0x0001), 10300u);
    }
    // ---- PURCHASE (EP) ----
    {
        PurchaseTransactionRequest req;
        req.wallet = WalletType::EP;
        req.key_id = 0x02;
        req.amount = 100;
        req.terminal_id = terminal;
        req.terminal_txn_seq = 0x00010003;
        req.terminal_date = date;
        req.terminal_time = time;
        req.key = demo_key(0x02);
        auto res = perform_purchase_transaction(card, req);
        CHECK(res.success && res.mac2_verified);
        CHECK_EQ(mock.wallet_balance(0x0002), 5150u);
    }
    // ---- CAPP PURCHASE ----
    {
        CappPurchaseTransactionRequest req;
        req.key_id = 0x02;
        req.amount = 50;
        req.terminal_id = terminal;
        req.terminal_txn_seq = 0x00010004;
        req.terminal_date = date;
        req.terminal_time = time;
        req.key = demo_key(0x02);
        CappCacheUpdate update;
        update.p1 = 0x01;
        update.short_file_id = 0;
        update.mode = CappRecordMode::FirstByIdentifier;
        update.data = from_hex("AA021122");
        req.cache_updates.push_back(update);
        auto res = perform_capp_purchase_transaction(card, req);
        CHECK(res.success && res.mac2_verified);
        CHECK(res.cache_responses.size() == 1 && res.cache_responses[0].ok());
        CHECK_EQ(mock.wallet_balance(0x0001), 10300u);
        CHECK_EQ(mock.wallet_balance(0x0002), 5100u);
    }
    // ---- CASH WITHDRAW ----
    {
        CashWithdrawTransactionRequest req;
        req.key_id = 0x02;
        req.amount = 150;
        req.terminal_id = terminal;
        req.terminal_txn_seq = 0x00010005;
        req.terminal_date = date;
        req.terminal_time = time;
        req.key = demo_key(0x02);
        auto res = perform_cash_withdraw_transaction(card, req);
        CHECK(res.success && res.mac2_verified);
        CHECK_EQ(mock.wallet_balance(0x0001), 10150u);
    }
    // ---- UNLOAD ----
    {
        UnloadTransactionRequest req;
        req.wallet = WalletType::ED;
        req.key_id = 0x03;
        req.amount = 200;
        req.terminal_id = terminal;
        req.host_date = date;
        req.host_time = time;
        req.key = demo_key(0x03);
        auto res = perform_unload_transaction(card, req);
        CHECK(res.success && res.mac1_verified);
        CHECK(res.mac3_verified);
        CHECK_EQ(mock.wallet_balance(0x0001), 9950u);
    }
    // ---- UPDATE OVERDRAW ----
    {
        UpdateOverdrawTransactionRequest req;
        req.key_id = 0x04;
        req.new_overdraft_limit = 1000;
        req.terminal_id = terminal;
        req.host_date = date;
        req.host_time = time;
        req.key = demo_key(0x04);
        auto res = perform_update_overdraw_transaction(card, req);
        CHECK(res.success && res.mac1_verified);
        CHECK(res.update.tac.size() == 4);
    }
    // ---- GREY LOCK + DEBIT FOR UNLOCK ----
    {
        GreyLockTransactionRequest req;
        req.wallet = WalletType::ED;
        req.key_id = 0x05;
        req.terminal_id = terminal;
        req.terminal_txn_seq = 0x0A0B0C0D;
        req.terminal_random = from_hex("11223344");
        req.date = date;
        req.time = time;
        req.grey_key = demo_key(0x05);
        auto lock = perform_grey_lock_transaction(card, req);
        CHECK(lock.success);
        CHECK(lock.lock.gtac.size() == 4 && lock.lock.mac2.size() == 4);

        DebitForUnlockRequest dreq;
        dreq.amount = 100;
        dreq.offline_txn_seq = 1;
        dreq.terminal_id = terminal;
        dreq.terminal_txn_seq = 0x0A0B0C0D;
        dreq.date = date;
        dreq.time = time;
        auto debit = perform_debit_for_unlock(card, lock, WalletType::ED, dreq);
        CHECK(debit.success);
        CHECK(debit.debit.tac.size() == 4);
        CHECK_EQ(mock.wallet_balance(0x0001), 9850u);
    }
    // ---- GREY UNLOCK init/command parse ----
    {
        auto init = initialize_for_grey_unlock(card, WalletType::ED, 0x05, terminal);
        CHECK(init.ok());
        CHECK(init.parsed);
        CHECK(init.mac1.size() == 4);
        auto unlock = grey_unlock(card, 100, date, time, from_hex("00000000"));
        CHECK(unlock.ok());
        CHECK(unlock.gtac.size() == 4 && unlock.mac2.size() == 4);
    }

    // Get balance / transaction prove.
    auto bal = get_balance(card, WalletType::ED);
    CHECK(bal.ok() && bal.parsed);
    CHECK_EQ(bal.balance, mock.wallet_balance(0x0001));
    auto prove = get_transaction_prove(card, 0x05, 0x0001);
    CHECK(prove.ok() && prove.mac.size() == 4 && prove.tac.size() == 4);
}

void test_scan() {
    MockCard mock;
    mock.install_demo();
    Card card(mock.transport());

    DirectoryScanOptions opt;
    opt.start_fid = 0x3F00;
    opt.recursive = true;
    opt.max_depth = 3;
    opt.explicit_fids = {0x3F01, 0x3F02, 0x0001, 0x0015, 0x0018, 0x0010};
    std::string json = scan_files_json(card, opt);
    CHECK(json.find("\"ok\": true") != std::string::npos);
    CHECK(json.find("\"fid\": \"3F01\"") != std::string::npos);
    CHECK(json.find("\"type\": \"DF\"") != std::string::npos);
    CHECK(json.find("\"type\": \"EF\"") != std::string::npos);
    CHECK(json.find("\"fid\": \"3F02\"") != std::string::npos);
    CHECK(json.find("\"name_hex\": \"a00000000386980701\"") != std::string::npos);
    CHECK(json.find("\"name\": \"SUBAPP.01\"") != std::string::npos);
    CHECK(json.find("\"fid\": \"0015\"") != std::string::npos);
    // After scanning the card is restored to MF.
    CHECK_EQ(select_file_id(card, 0x0015).sw(), 0x6A82);

    // Non-recursive scan finds only top level.
    DirectoryScanOptions opt2;
    opt2.start_fid = 0x3F00;
    opt2.recursive = false;
    opt2.explicit_fids = {0x3F01, 0x3F02};
    std::string json2 = scan_files_json(card, opt2);
    CHECK(json2.find("\"ok\": true") != std::string::npos);
    CHECK(json2.find("\"fid\": \"3F01\"") != std::string::npos);
    // 3F02 is not at MF level, so it must not appear as a top-level child.
    CHECK(json2.find("\"fid\": \"3F02\"") == std::string::npos);
    // Only the root and 3F01 should be present (no nested children under 3F01).
    size_t fid_occurrences = 0;
    for (size_t pos = json2.find("\"fid\""); pos != std::string::npos;
         pos = json2.find("\"fid\"", pos + 1)) {
        ++fid_occurrences;
    }
    CHECK_EQ(fid_occurrences, 2u);

    // Scan starting inside a DF by name.
    DirectoryScanOptions opt3;
    opt3.start_by_name = true;
    opt3.start_name = from_hex("A00000000386980701");
    opt3.recursive = true;
    opt3.max_depth = 1;
    opt3.explicit_fids = {0x0001, 0x0002, 0x0015};
    std::string json3 = scan_files_json(card, opt3);
    CHECK(json3.find("\"ok\": true") != std::string::npos);
    CHECK(json3.find("\"fid\": \"0001\"") != std::string::npos);
    CHECK(json3.find("\"fid\": \"0002\"") != std::string::npos);

    // Error JSON when start FID is missing.
    DirectoryScanOptions opt4;
    opt4.start_fid = 0x7F7F;
    std::string err = scan_files_json(card, opt4);
    CHECK(err.find("\"ok\": false") != std::string::npos);
    CHECK(err.find("6A82") != std::string::npos);
}

}  // namespace

int main() {
    test_crypto();
    test_types();
    test_transport();
    test_mock_basic_and_navigation();
    test_pin_and_keys();
    test_line_protection();
    test_template_layout_and_duplicate_key_ids();
    test_transactions();
    test_scan();

    std::cout << "Checks: " << g_checks << ", failures: " << g_failures << "\n";
    return g_failures == 0 ? 0 : 1;
}
