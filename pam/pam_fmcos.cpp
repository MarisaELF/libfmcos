#include "login_card.hpp"

#include <security/pam_ext.h>
#include <security/pam_modules.h>

#include <chrono>
#include <cstdlib>
#include <cstring>
#include <map>
#include <string>
#include <syslog.h>
#include <thread>

using namespace fmcos_login;

namespace {

struct PamOptions {
    TransportOptions transport;
    std::string key_file;  // 可选覆盖默认 <home>/.fmcos-login/key
    unsigned timeout_seconds = 30;  // 等待刷卡的超时时间
    bool debug = false;
};

PamOptions parse_options(int argc, const char** argv) {
    PamOptions opts;
    for (int i = 0; i < argc; ++i) {
        if (!argv[i]) continue;
        std::string arg = argv[i];
        size_t eq = arg.find('=');
        std::string name = eq == std::string::npos ? arg : arg.substr(0, eq);
        std::string value = eq == std::string::npos ? "" : arg.substr(eq + 1);
        if (name == "debug" && eq == std::string::npos) {
            opts.debug = true;
        } else if (name == "backend") {
            opts.transport.backend = value;
        } else if (name == "reader") {
            opts.transport.reader = value;
        } else if (name == "device") {
            opts.transport.device = value;
        } else if (name == "keyfile") {
            opts.key_file = value;
        } else if (name == "timeout") {
            char* end = nullptr;
            unsigned long v = std::strtoul(value.c_str(), &end, 10);
            if (end && *end == '\0' && v >= 1 && v <= 600) {
                opts.timeout_seconds = static_cast<unsigned>(v);
            }
        }
    }
    return opts;
}

std::string expand_key_file(const std::string& configured, const std::string& home) {
    if (configured.empty()) return key_file_path_for_home(home);
    if (configured.rfind("~/", 0) == 0) {
        std::string h = home;
        if (!h.empty() && h.back() == '/') return h + configured.substr(2);
        return h + "/" + configured.substr(2);
    }
    return configured;
}

}  // namespace

PAM_EXTERN int pam_sm_authenticate(pam_handle_t* pamh, int flags, int argc,
                                   const char** argv) {
    (void)flags;
    PamOptions opts = parse_options(argc, argv);
    const char* user = nullptr;
    int rc = pam_get_user(pamh, &user, nullptr);
    if (rc != PAM_SUCCESS || !user || !*user) {
        pam_syslog(pamh, LOG_ERR, "pam_fmcos: failed to get user name");
        return PAM_AUTH_ERR;
    }

    std::string error;
    UserInfo info;
    if (!user_info(user, info, error)) {
        pam_syslog(pamh, LOG_ERR, "pam_fmcos(%s): %s", user, error.c_str());
        return PAM_USER_UNKNOWN;
    }
    std::string key_path = expand_key_file(opts.key_file, info.home);
    LoginCardConfig cfg;
    if (!load_key_file(key_path, cfg, info.uid, error)) {
        pam_syslog(pamh, LOG_ERR, "pam_fmcos(%s): %s", user, error.c_str());
        return PAM_AUTH_ERR;
    }

    if (opts.debug) {
        pam_syslog(pamh, LOG_DEBUG,
                   "pam_fmcos(%s): backend=%s key_file=%s key_id=%02X timeout=%us", user,
                   opts.transport.backend.c_str(), key_path.c_str(), cfg.key_id,
                   opts.timeout_seconds);
    }

    const auto deadline =
        std::chrono::steady_clock::now() + std::chrono::seconds(opts.timeout_seconds);
    bool prompted = false;
    bool ok = false;
    bool timed_out = false;
    for (;;) {
        TransportOutcome outcome = with_card_transport_ex(
            opts.transport,
            [&](fmcos::Card& card, std::string& err) -> bool {
                return verify_login_card(card, cfg, err);
            },
            error);
        if (outcome == TransportOutcome::Success) {
            ok = true;
            break;
        }
        if (outcome != TransportOutcome::NoCard) {
            break;
        }
        if (!prompted) {
            prompted = true;
            (void)pam_info(pamh, "%s",
                           "Please swipe your authentication card...");
            if (opts.debug) {
                pam_syslog(pamh, LOG_INFO,
                           "pam_fmcos(%s): no card detected, waiting up to %us", user,
                           opts.timeout_seconds);
            }
        }
        if (std::chrono::steady_clock::now() >= deadline) {
            timed_out = true;
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
    }
    if (!ok) {
        if (timed_out) {
            pam_syslog(pamh, LOG_ERR,
                       "pam_fmcos(%s): timed out waiting for card: %s", user,
                       error.c_str());
            (void)pam_info(pamh, "%s", "等待登录卡超时。");
        } else {
            pam_syslog(pamh, LOG_ERR, "pam_fmcos(%s): authentication failed: %s", user,
                       error.c_str());
        }
        return PAM_AUTH_ERR;
    }
    if (opts.debug) {
        pam_syslog(pamh, LOG_INFO, "pam_fmcos(%s): card authentication succeeded", user);
    }
    return PAM_SUCCESS;
}

PAM_EXTERN int pam_sm_setcred(pam_handle_t* pamh, int flags, int argc,
                              const char** argv) {
    (void)pamh;
    (void)flags;
    (void)argc;
    (void)argv;
    return PAM_SUCCESS;
}

PAM_EXTERN int pam_sm_acct_mgmt(pam_handle_t* pamh, int flags, int argc,
                                const char** argv) {
    (void)pamh;
    (void)flags;
    (void)argc;
    (void)argv;
    return PAM_SUCCESS;
}
