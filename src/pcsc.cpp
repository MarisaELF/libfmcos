#include "fmcos/pcsc.hpp"

#include <dlfcn.h>

#include <cstdio>
#include <cstring>
#include <stdexcept>

namespace fmcos {

namespace {

// Minimal PC/SC declarations (avoids build-time pcsclite dependency).
using DWORD = unsigned long;
using LONG = long;
#if defined(__LP64__)
using SCARDCONTEXT = long;
using SCARDHANDLE = long;
#else
using SCARDCONTEXT = long;
using SCARDHANDLE = long;
#endif
using LPCSTR = const char*;
using LPSTR = char*;
using LPCBYTE = const unsigned char*;
using LPBYTE = unsigned char*;

struct SCARD_IO_REQUEST {
    DWORD dwProtocol;
    DWORD cbPciLength;
};

constexpr LONG SCARD_S_SUCCESS = 0;
constexpr DWORD SCARD_SCOPE_SYSTEM = 2;
constexpr DWORD SCARD_SHARE_SHARED = 2;
constexpr DWORD SCARD_SHARE_EXCLUSIVE = 1;
constexpr DWORD SCARD_PROTOCOL_T0 = 1;
constexpr DWORD SCARD_PROTOCOL_T1 = 2;
constexpr DWORD SCARD_PROTOCOL_ANY = 3;
constexpr DWORD SCARD_LEAVE_CARD = 0;
constexpr DWORD SCARD_UNPOWER_CARD = 2;
constexpr DWORD MAX_BUFFER_SIZE = 65548;

std::string pcsc_error(LONG rc) {
    switch (static_cast<unsigned long>(rc)) {
        case 0x80100001: return "SCARD_F_INTERNAL_ERROR";
        case 0x80100002: return "SCARD_E_CANCELLED";
        case 0x80100003: return "SCARD_E_INVALID_HANDLE";
        case 0x80100004: return "SCARD_E_INVALID_PARAMETER";
        case 0x80100005: return "SCARD_E_INVALID_TARGET";
        case 0x80100006: return "SCARD_E_NO_MEMORY";
        case 0x80100007: return "SCARD_F_WAITED_TOO_LONG";
        case 0x80100008: return "SCARD_E_INSUFFICIENT_BUFFER";
        case 0x80100009: return "SCARD_E_UNKNOWN_READER";
        case 0x8010000A: return "SCARD_E_TIMEOUT";
        case 0x8010000B: return "SCARD_E_SHARING_VIOLATION";
        case 0x8010000C: return "SCARD_E_NO_SMARTCARD";
        case 0x8010000D: return "SCARD_E_UNKNOWN_CARD";
        case 0x8010000E: return "SCARD_E_CANT_DISPOSE";
        case 0x8010000F: return "SCARD_E_PROTO_MISMATCH";
        case 0x80100010: return "SCARD_E_NOT_READY";
        case 0x80100011: return "SCARD_E_INVALID_VALUE";
        case 0x80100012: return "SCARD_E_SYSTEM_CANCELLED";
        case 0x80100013: return "SCARD_F_COMM_ERROR";
        case 0x80100014: return "SCARD_F_UNKNOWN_ERROR";
        case 0x80100015: return "SCARD_E_INVALID_ATR";
        case 0x80100016: return "SCARD_E_NOT_TRANSACTED";
        case 0x80100017: return "SCARD_E_READER_UNAVAILABLE";
        case 0x80100018: return "SCARD_P_SHUTDOWN";
        case 0x80100019: return "SCARD_E_PCI_TOO_SMALL";
        case 0x8010001A: return "SCARD_E_READER_UNSUPPORTED";
        case 0x8010001B: return "SCARD_E_DUPLICATE_READER";
        case 0x8010001C: return "SCARD_E_CARD_UNSUPPORTED";
        case 0x8010001D: return "SCARD_E_NO_SERVICE";
        case 0x8010001E: return "SCARD_E_SERVICE_STOPPED";
        case 0x8010001F: return "SCARD_E_UNEXPECTED";
        case 0x80100020: return "SCARD_E_ICC_INSTALLATION";
        case 0x80100021: return "SCARD_E_ICC_CREATEORDER";
        case 0x80100022: return "SCARD_E_UNSUPPORTED_FEATURE";
        case 0x80100023: return "SCARD_E_DIR_NOT_FOUND";
        case 0x80100024: return "SCARD_E_FILE_NOT_FOUND";
        case 0x80100025: return "SCARD_E_NO_DIR";
        case 0x80100026: return "SCARD_E_NO_FILE";
        case 0x80100027: return "SCARD_E_NO_ACCESS";
        case 0x80100028: return "SCARD_E_WRITE_TOO_MANY";
        case 0x80100029: return "SCARD_E_BAD_SEEK";
        case 0x8010002A: return "SCARD_E_INVALID_CHV";
        case 0x8010002B: return "SCARD_E_UNKNOWN_RES_MNG";
        case 0x8010002C: return "SCARD_E_NO_SUCH_CERTIFICATE";
        case 0x8010002D: return "SCARD_E_CERTIFICATE_UNAVAILABLE";
        case 0x8010002E: return "SCARD_E_NO_READERS_AVAILABLE";
        case 0x8010002F: return "SCARD_E_COMM_DATA_LOST";
        case 0x80100030: return "SCARD_E_NO_KEY_CONTAINER";
        case 0x80100031: return "SCARD_E_SERVER_TOO_BUSY";
        case 0x80100032: return "SCARD_E_PIN_CACHE_EXPIRED";
        case 0x80100033: return "SCARD_E_NO_PIN_CACHE";
        case 0x80100034: return "SCARD_E_READ_ONLY_CARD";
        case 0x80100065: return "SCARD_W_UNSUPPORTED_CARD";
        case 0x80100066: return "SCARD_W_UNRESPONSIVE_CARD";
        case 0x80100067: return "SCARD_W_UNPOWERED_CARD";
        case 0x80100068: return "SCARD_W_RESET_CARD";
        case 0x80100069: return "SCARD_W_REMOVED_CARD";
        case 0x8010006A: return "SCARD_W_SECURITY_VIOLATION";
        case 0x8010006B: return "SCARD_W_WRONG_CHV";
        case 0x8010006C: return "SCARD_W_CHV_BLOCKED";
        case 0x8010006D: return "SCARD_W_EOF";
        case 0x8010006E: return "SCARD_W_CANCELLED_BY_USER";
        case 0x8010006F: return "SCARD_W_CARD_NOT_AUTHENTICATED";
        default: {
            char buf[32];
            std::snprintf(buf, sizeof(buf), "0x%08lX", static_cast<unsigned long>(rc));
            return buf;
        }
    }
}

struct Api {
    void* handle = nullptr;
    LONG (*EstablishContext)(DWORD, const void*, const void*, SCARDCONTEXT*) = nullptr;
    LONG (*ReleaseContext)(SCARDCONTEXT) = nullptr;
    LONG (*ListReaders)(SCARDCONTEXT, LPCSTR, LPSTR, DWORD*) = nullptr;
    LONG (*Connect)(SCARDCONTEXT, LPCSTR, DWORD, DWORD, SCARDHANDLE*, DWORD*) = nullptr;
    LONG (*Disconnect)(SCARDHANDLE, DWORD) = nullptr;
    LONG (*Transmit)(SCARDHANDLE, const SCARD_IO_REQUEST*, LPCBYTE, DWORD,
                     SCARD_IO_REQUEST*, LPBYTE, DWORD*) = nullptr;
    LONG (*Status)(SCARDHANDLE, LPSTR, DWORD*, DWORD*, DWORD*, unsigned char*, DWORD*) =
        nullptr;

    void load() {
        if (handle) return;
        handle = dlopen("libpcsclite.so.1", RTLD_NOW | RTLD_LOCAL);
        if (!handle) handle = dlopen("libpcsclite.so", RTLD_NOW | RTLD_LOCAL);
        if (!handle) {
            throw std::runtime_error(std::string("cannot load libpcsclite: ") + dlerror());
        }
        auto sym = [&](const char* name) -> void* {
            void* p = dlsym(handle, name);
            if (!p) {
                dlclose(handle);
                handle = nullptr;
                throw std::runtime_error(std::string("missing PC/SC symbol: ") + name);
            }
            return p;
        };
        EstablishContext = reinterpret_cast<decltype(EstablishContext)>(sym("SCardEstablishContext"));
        ReleaseContext = reinterpret_cast<decltype(ReleaseContext)>(sym("SCardReleaseContext"));
        ListReaders = reinterpret_cast<decltype(ListReaders)>(sym("SCardListReaders"));
        Connect = reinterpret_cast<decltype(Connect)>(sym("SCardConnect"));
        Disconnect = reinterpret_cast<decltype(Disconnect)>(sym("SCardDisconnect"));
        Transmit = reinterpret_cast<decltype(Transmit)>(sym("SCardTransmit"));
        Status = reinterpret_cast<decltype(Status)>(sym("SCardStatus"));
    }

    void unload() {
        if (handle) {
            dlclose(handle);
            handle = nullptr;
        }
    }
};

}  // namespace

struct Pcsc::Impl {
    Api api;
    SCARDCONTEXT ctx = 0;
    SCARDHANDLE card = 0;
    DWORD active_protocol = SCARD_PROTOCOL_T0;
    bool have_ctx = false;
    bool have_card = false;
    std::string reader_name;
    bool shared_mode = true;

    ~Impl() { disconnect(); }

    void ensure_context() {
        if (have_ctx) return;
        api.load();
        LONG rc = api.EstablishContext(SCARD_SCOPE_SYSTEM, nullptr, nullptr, &ctx);
        if (rc != SCARD_S_SUCCESS) {
            throw std::runtime_error("SCardEstablishContext failed: " + pcsc_error(rc));
        }
        have_ctx = true;
    }

    void disconnect() {
        if (have_card) {
            if (api.Disconnect) api.Disconnect(card, SCARD_LEAVE_CARD);
            have_card = false;
            card = 0;
        }
        if (have_ctx) {
            if (api.ReleaseContext) api.ReleaseContext(ctx);
            have_ctx = false;
            ctx = 0;
        }
    }
};

Pcsc::Pcsc() : impl_(std::make_unique<Impl>()) {}
Pcsc::~Pcsc() = default;

std::vector<std::string> Pcsc::readers() {
    impl_->ensure_context();
    DWORD len = 0;
    LONG rc = impl_->api.ListReaders(impl_->ctx, nullptr, nullptr, &len);
    if (rc == 0x8010002E) return {};
    if (rc != SCARD_S_SUCCESS) {
        throw std::runtime_error("SCardListReaders(size) failed: " + pcsc_error(rc));
    }
    std::vector<char> buf(len + 1, '\0');
    rc = impl_->api.ListReaders(impl_->ctx, nullptr, buf.data(), &len);
    if (rc != SCARD_S_SUCCESS) {
        throw std::runtime_error("SCardListReaders failed: " + pcsc_error(rc));
    }
    std::vector<std::string> out;
    size_t pos = 0;
    while (pos < len && buf[pos] != '\0') {
        out.emplace_back(buf.data() + pos);
        pos += out.back().size() + 1;
    }
    return out;
}

void Pcsc::connect(const std::string& reader, bool shared) {
    impl_->disconnect();
    impl_->ensure_context();
    std::string name = reader;
    if (name.empty()) {
        auto list = readers();
        if (list.empty()) throw std::runtime_error("no PC/SC readers available");
        name = list.front();
    }
    // Save reader info for potential auto-reconnect later.
    impl_->reader_name = name;
    impl_->shared_mode = shared;
    
    DWORD protocols = SCARD_PROTOCOL_ANY;
    DWORD mode = shared ? SCARD_SHARE_SHARED : SCARD_SHARE_EXCLUSIVE;
    LONG rc = impl_->api.Connect(impl_->ctx, name.c_str(), mode, protocols, &impl_->card,
                                 &impl_->active_protocol);
    if (rc != SCARD_S_SUCCESS) {
        impl_->have_card = false;
        throw std::runtime_error("SCardConnect(" + name + ") failed: " + pcsc_error(rc));
    }
    impl_->have_card = true;
}

void Pcsc::connect_lazy(const std::string& reader, bool shared) {
    impl_->disconnect();
    impl_->ensure_context();
    std::string name = reader;
    if (name.empty()) {
        auto list = readers();
        if (list.empty()) throw std::runtime_error("no PC/SC readers available");
        name = list.front();
    }
    // Save reader info but don't connect yet. Connection will happen on first transmit.
    impl_->reader_name = name;
    impl_->shared_mode = shared;
    impl_->have_card = false;
}

void Pcsc::disconnect() { impl_->disconnect(); }
bool Pcsc::connected() const { return impl_->have_card; }

Bytes Pcsc::transmit(const Bytes& command_apdu) {
    // Auto-connect if not connected yet (lazy connection mode).
    if (!impl_->have_card && !impl_->reader_name.empty()) {
        try {
            DWORD protocols = SCARD_PROTOCOL_ANY;
            DWORD mode = impl_->shared_mode ? SCARD_SHARE_SHARED : SCARD_SHARE_EXCLUSIVE;
            LONG rc = impl_->api.Connect(impl_->ctx, impl_->reader_name.c_str(), mode, protocols,
                                         &impl_->card, &impl_->active_protocol);
            if (rc == SCARD_S_SUCCESS) {
                impl_->have_card = true;
            }
        } catch (...) {
            // Will fail below with appropriate message.
        }
    }
    
    if (!impl_->have_card) throw std::runtime_error("PC/SC card is not connected");
    
    // Try transmit, with one retry on card removal errors after reconnecting.
    for (int attempt = 0; attempt < 2; ++attempt) {
        SCARD_IO_REQUEST send_pci{};
        send_pci.dwProtocol = impl_->active_protocol;
        send_pci.cbPciLength = sizeof(SCARD_IO_REQUEST);
        Bytes recv(MAX_BUFFER_SIZE, 0);
        DWORD recv_len = static_cast<DWORD>(recv.size());
        LONG rc = impl_->api.Transmit(impl_->card, &send_pci, command_apdu.data(),
                                      static_cast<DWORD>(command_apdu.size()), nullptr,
                                      recv.data(), &recv_len);
        if (rc == SCARD_S_SUCCESS) {
            recv.resize(recv_len);
            return recv;
        }
        
        // On first attempt, check if card was removed and try to reconnect.
        if (attempt == 0) {
            bool is_card_removed = (rc == 0x80100069) ||  // SCARD_W_REMOVED_CARD
                                   (rc == 0x8010000C) ||  // SCARD_E_NO_SMARTCARD
                                   (rc == 0x80100066) ||  // SCARD_W_UNRESPONSIVE_CARD
                                   (rc == 0x80100067);    // SCARD_W_UNPOWERED_CARD
            if (is_card_removed && !impl_->reader_name.empty()) {
                try {
                    // Disconnect and reconnect.
                    if (impl_->have_card) {
                        impl_->api.Disconnect(impl_->card, SCARD_LEAVE_CARD);
                        impl_->have_card = false;
                        impl_->card = 0;
                    }
                    DWORD protocols = SCARD_PROTOCOL_ANY;
                    DWORD mode = impl_->shared_mode ? SCARD_SHARE_SHARED : SCARD_SHARE_EXCLUSIVE;
                    LONG reconnect_rc = impl_->api.Connect(impl_->ctx, impl_->reader_name.c_str(),
                                                           mode, protocols, &impl_->card,
                                                           &impl_->active_protocol);
                    if (reconnect_rc == SCARD_S_SUCCESS) {
                        impl_->have_card = true;
                        // Retry the transmit.
                        continue;
                    }
                } catch (...) {
                    // Reconnection failed, fall through to throw original error.
                }
            }
        }
        
        // Failed after retry or non-recoverable error.
        throw std::runtime_error("SCardTransmit failed: " + pcsc_error(rc));
    }
    
    // Should not reach here.
    throw std::runtime_error("SCardTransmit failed after retry");
}

ApduTransport Pcsc::transport() {
    return [this](const Bytes& apdu) -> Bytes { return transmit(apdu); };
}

}  // namespace fmcos
