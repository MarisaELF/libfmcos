#include "login_card.hpp"

#include <security/pam_ext.h>
#include <security/pam_modules.h>

#include <cstring>
#include <syslog.h>
#include <map>
#include <string>

using namespace fmcos_login;

namespace {

struct PamOptions {
    TransportOptions transport;
    std::string key_file;  // 可选覆盖默认 <home>/.fmcos-login/key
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
    std::string home;
    if (!user_home_dir(user, home, error)) {
        pam_syslog(pamh, LOG_ERR, "pam_fmcos(%s): %s", user, error.c_str());
        return PAM_USER_UNKNOWN;
    }
    std::string key_path = expand_key_file(opts.key_file, home);
    LoginCardConfig cfg;
    if (!load_key_file(key_path, cfg, true, error)) {
        pam_syslog(pamh, LOG_ERR, "pam_fmcos(%s): %s", user, error.c_str());
        return PAM_AUTH_ERR;
    }

    if (opts.debug) {
        pam_syslog(pamh, LOG_DEBUG,
                   "pam_fmcos(%s): backend=%s key_file=%s key_id=%02X", user,
                   opts.transport.backend.c_str(), key_path.c_str(), cfg.key_id);
    }

    bool ok = with_card_transport(
        opts.transport,
        [&](fmcos::Card& card, std::string& err) -> bool {
            return verify_login_card(card, cfg, err);
        },
        error);
    if (!ok) {
        pam_syslog(pamh, LOG_ERR, "pam_fmcos(%s): authentication failed: %s", user,
                   error.c_str());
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
