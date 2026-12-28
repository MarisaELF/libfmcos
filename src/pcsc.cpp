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
        case 0x80100004: return "SCARD_E_INVALID_PARAMETER";
        case 0x80100005: return "SCARD_E_INVALID_HANDLE";
        case 0x80100008: return "SCARD_E_INSUFFICIENT_BUFFER";
        case 0x80100009: return "SCARD_E_UNKNOWN_READER";
        case 0x8010000B: return "SCARD_E_SHARING_VIOLATION";
        case 0x8010000C: return "SCARD_E_NO_SMARTCARD";
        case 0x8010000E: return "SCARD_E_NO_SERVICE";
        case 0x80100016: return "SCARD_E_NOT_TRANSACTED";
        case 0x80100017: return "SCARD_E_READER_UNAVAILABLE";
        case 0x8010001D: return "SCARD_E_NO_SERVICE";
        case 0x8010002E: return "SCARD_E_NO_READERS_AVAILABLE";
        case 0x80100069: return "SCARD_W_REMOVED_CARD";
        case 0x80100065: return "SCARD_W_UNRESPONSIVE_CARD";
        case 0x80100066: return "SCARD_W_UNPOWERED_CARD";
        case 0x80100067: return "SCARD_W_RESET_CARD";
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
    DWORD protocols = SCARD_PROTOCOL_ANY;
    DWORD mode = shared ? SCARD_SHARE_SHARED : SCARD_SHARE_EXCLUSIVE;
    LONG rc = impl_->api.Connect(impl_->ctx, name.c_str(), mode, protocols, &impl_->card,
                                 &impl_->active_protocol);
    if (rc != SCARD_S_SUCCESS) {
        throw std::runtime_error("SCardConnect(" + name + ") failed: " + pcsc_error(rc));
    }
    impl_->have_card = true;
}

void Pcsc::disconnect() { impl_->disconnect(); }
bool Pcsc::connected() const { return impl_->have_card; }

Bytes Pcsc::transmit(const Bytes& command_apdu) {
    if (!impl_->have_card) throw std::runtime_error("PC/SC card is not connected");
    SCARD_IO_REQUEST send_pci{};
    send_pci.dwProtocol = impl_->active_protocol;
    send_pci.cbPciLength = sizeof(SCARD_IO_REQUEST);
    Bytes recv(MAX_BUFFER_SIZE, 0);
    DWORD recv_len = static_cast<DWORD>(recv.size());
    LONG rc = impl_->api.Transmit(impl_->card, &send_pci, command_apdu.data(),
                                  static_cast<DWORD>(command_apdu.size()), nullptr,
                                  recv.data(), &recv_len);
    if (rc != SCARD_S_SUCCESS) {
        throw std::runtime_error("SCardTransmit failed: " + pcsc_error(rc));
    }
    recv.resize(recv_len);
    return recv;
}

ApduTransport Pcsc::transport() {
    return [this](const Bytes& apdu) -> Bytes { return transmit(apdu); };
}

}  // namespace fmcos
