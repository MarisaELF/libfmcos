#pragma once

#include "fmcos/transport.hpp"
#include "fmcos/types.hpp"

#include <memory>
#include <string>
#include <vector>

namespace fmcos {

/**
 * PC/SC transport loaded at runtime with dlopen("libpcsclite.so.1").
 *
 * This avoids a build-time dependency on pcsc-lite headers or libraries and
 * works with any CCID reader exposed through the PC/SC daemon.
 */
class Pcsc {
public:
    Pcsc();
    ~Pcsc();

    Pcsc(const Pcsc&) = delete;
    Pcsc& operator=(const Pcsc&) = delete;

    /** List available PC/SC readers. */
    std::vector<std::string> readers();

    /**
     * Connect to a reader. When `reader` is empty, the first available reader
     * is used. `shared` selects SCARD_SHARE_SHARED vs SCARD_SHARE_EXCLUSIVE.
     * If `protocol` is 0, T=0|T=1 is requested and the active protocol is used.
     */
    void connect(const std::string& reader = "", bool shared = true);
    
    /**
     * Prepare for lazy connection: save reader info but don't connect yet.
     * Connection happens on first transmit. Throws only if no readers available.
     */
    void connect_lazy(const std::string& reader = "", bool shared = true);

    void disconnect();
    bool connected() const;

    /** Send one raw command APDU and return the raw response APDU. */
    Bytes transmit(const Bytes& command_apdu);

    /** Returns an APDU transport callback bound to this Pcsc instance. */
    ApduTransport transport();

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

}  // namespace fmcos
