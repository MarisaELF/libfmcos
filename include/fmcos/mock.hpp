#pragma once

#include "fmcos/commands.hpp"

#include <memory>

namespace fmcos {

/**
 * In-memory stateful FMCOS card emulator for unit tests and CLI demos.
 *
 * It implements the APDU command set sufficiently to exercise the library:
 * file creation/selection/read/write, keys/authentication, PIN handling,
 * PBOC ED/EP transactions and basic fuel-card grey-lock commands.
 * It is intentionally permissive about access permissions and does not model
 * EEPROM wear, power loss or every malformed-input corner case.
 */
class MockCard {
public:
    MockCard();
    ~MockCard();

    MockCard(const MockCard&) = delete;
    MockCard& operator=(const MockCard&) = delete;

    /** Reset to a blank card containing only the MF (1PAY.SYS.DDF01). */
    void reset();

    /**
     * Populate an example payment application under MF:
     *   ADF 3F01 "A00000000386980701" with key file 0010, binary 0015,
     *   cyclic transaction log 0018, ED wallet 0001, EP wallet 0002,
     *   and nested DF 3F02 "SUBAPP.01" with binary file 0003.
     * Default keys and PIN are available via demo_* constants below.
     */
    void install_demo();

    /** APDU transport callback. The MockCard must outlive the callback/card. */
    ApduTransport transport();
    /** Process one raw command APDU and return raw response APDU (data || SW1 SW2). */
    Bytes handle(const Bytes& command_apdu);

    /** Introspection helpers (mainly for tests). */
    uint8_t mf_security_state() const;
    uint8_t current_dir_security_state() const;
    bool card_blocked() const;
    bool application_locked() const;
    uint32_t wallet_balance(uint16_t wallet_fid) const;

    /** Fix the pseudo-random generator seed for reproducible tests. */
    void set_random_seed(uint32_t seed);

    // Demo configuration constants (useful to tests/CLI).
    static constexpr uint16_t DEMO_ADF_FID = 0x3F01;
    static constexpr uint16_t DEMO_SUBDF_FID = 0x3F02;
    static constexpr uint8_t DEMO_AUTH_KEY_ID = 0x00;
    static constexpr uint8_t DEMO_PIN_KEY_ID = 0x08;
    static constexpr uint8_t DEMO_KEY_ID = 0x00;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

}  // namespace fmcos
