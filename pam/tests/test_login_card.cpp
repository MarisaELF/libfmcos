#include "login_card.hpp"

#include "fmcos/commands.hpp"
#include "fmcos/crypto.hpp"
#include "fmcos/mock.hpp"
#include "fmcos/types.hpp"

#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <iostream>
#include <string>
#include <sys/stat.h>
#include <unistd.h>

using namespace fmcos;
using namespace fmcos_login;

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

LoginCardConfig sample_config() {
    LoginCardConfig cfg;
    cfg.key_id = 0x09;
    cfg.aid = from_hex("A00000000386980701");
    cfg.key = from_hex("0011223344556677");
    cfg.key_type = 0x30;
    cfg.usage_rights = 0xF0;
    cfg.change_rights = 0xFA;
    cfg.key_version = 0x01;
    cfg.algorithm_id = 0x01;
    return cfg;
}

void test_key_file_text() {
    LoginCardConfig cfg = sample_config();
    std::string text = serialize_key_file(cfg);
    CHECK(text.find("version=1") != std::string::npos);
    CHECK(text.find("aid=a00000000386980701") != std::string::npos ||
          text.find("aid=A00000000386980701") != std::string::npos);
    CHECK(text.find("key=0011223344556677") != std::string::npos);

    LoginCardConfig parsed;
    std::string error;
    CHECK(parse_key_file(text, parsed, error));
    CHECK(parsed.key_id == cfg.key_id);
    CHECK(parsed.aid == cfg.aid);
    CHECK(!parsed.has_fid);
    CHECK(parsed.key == cfg.key);
    CHECK(parsed.key_type == cfg.key_type);
    CHECK(parsed.usage_rights == cfg.usage_rights);
    CHECK(parsed.change_rights == cfg.change_rights);
    CHECK(parsed.key_version == cfg.key_version);
    CHECK(parsed.algorithm_id == cfg.algorithm_id);

    // FID based config.
    LoginCardConfig fid_cfg = sample_config();
    fid_cfg.aid.clear();
    fid_cfg.has_fid = true;
    fid_cfg.fid = 0x3F01;
    parsed = LoginCardConfig{};
    CHECK(parse_key_file(serialize_key_file(fid_cfg), parsed, error));
    CHECK(parsed.aid.empty() && parsed.has_fid && parsed.fid == 0x3F01);

    // Bad key length / missing key / invalid hex must be rejected.
    std::string bad = text;
    auto pos = bad.find("key=0011223344556677");
    bad.replace(pos, 22, "key=001122");
    parsed = LoginCardConfig{};
    CHECK(!parse_key_file(bad, parsed, error));

    CHECK(!parse_key_file("version=1\nkey_id=09\nkey=0011223344556677\n", parsed, error));
    CHECK(!parse_key_file("version=1\nkey_id=09\naid=A00000000386980701\nkey=zz\n", parsed,
                          error));
    CHECK(!parse_key_file("version=2\nkey_id=09\naid=A00000000386980701\nkey=0011223344556677\n",
                          parsed, error));
}

void test_key_file_io() {
    char path[] = "/tmp/fmcos_login_key_test_XXXXXX";
    int fd = mkstemp(path);
    CHECK(fd >= 0);
    if (fd < 0) return;
    LoginCardConfig cfg = sample_config();
    std::string text = serialize_key_file(cfg);
    CHECK(write(fd, text.data(), text.size()) == static_cast<ssize_t>(text.size()));
    CHECK(fchmod(fd, 0600) == 0);
    close(fd);

    LoginCardConfig loaded;
    std::string error;
    CHECK(load_key_file(path, loaded, false, error));
    CHECK(loaded.key == cfg.key && loaded.key_id == cfg.key_id);

    // Security check rejects group/other-accessible files even if parseable.
    CHECK(chmod(path, 0644) == 0);
    loaded = LoginCardConfig{};
    CHECK(!load_key_file(path, loaded, true, error));

    // Symlink is refused (O_NOFOLLOW).
    std::string link_path = std::string(path) + ".link";
    unlink(link_path.c_str());
    CHECK(symlink(path, link_path.c_str()) == 0);
    loaded = LoginCardConfig{};
    CHECK(!load_key_file(link_path, loaded, false, error));
    unlink(link_path.c_str());
    unlink(path);
}

void test_mock_internal_auth() {
    MockCard mock;
    mock.install_demo();
    Card card(mock.transport());
    CHECK(select_mf(card).ok());
    CHECK(select_by_name(card, from_hex("A00000000386980701")).ok());

    LoginCardConfig cfg = sample_config();
    KeyRecord rec;
    rec.type = cfg.key_type;
    rec.usage_rights = cfg.usage_rights;
    rec.change_rights = cfg.change_rights;
    rec.key_version = cfg.key_version;
    rec.algorithm_id = cfg.algorithm_id;
    rec.key = cfg.key;
    CHECK(add_key(card, cfg.key_id, rec).ok());

    std::string error;
    CHECK(verify_login_challenge(card, cfg, from_hex("0102030405060708"), error));

    LoginCardConfig wrong_key = cfg;
    wrong_key.key = from_hex("8899aabbccddeeff");
    CHECK(!verify_login_challenge(card, wrong_key, from_hex("0102030405060708"), error));
    CHECK(error.find("不匹配") != std::string::npos);

    LoginCardConfig wrong_id = cfg;
    wrong_id.key_id = 0x0A;
    CHECK(!verify_login_challenge(card, wrong_id, from_hex("0102030405060708"), error));

    LoginCardConfig wrong_aid = cfg;
    wrong_aid.aid = from_hex("A00000000386980799");
    CHECK(!verify_login_challenge(card, wrong_aid, from_hex("0102030405060708"), error));

    // FID fallback selection also works for the demo ADF 3F01.
    LoginCardConfig by_fid = cfg;
    by_fid.aid.clear();
    by_fid.has_fid = true;
    by_fid.fid = 0x3F01;
    CHECK(verify_login_challenge(card, by_fid, from_hex("0102030405060708"), error));

    // Generated random challenge path.
    error.clear();
    CHECK(verify_login_card(card, cfg, error));
    CHECK(error.empty());
}

void test_helpers() {
    CHECK(key_file_path_for_home("/home/alice") == "/home/alice/.fmcos-login/key");
    CHECK(key_file_path_for_home("/home/alice/") == "/home/alice/.fmcos-login/key");
    std::string home;
    std::string error;
    CHECK(user_home_dir("root", home, error));
    CHECK(!home.empty() && home[0] == '/');
    CHECK(!user_home_dir("definitely_no_such_user_12345", home, error));

    Bytes random;
    CHECK(generate_random_bytes(random, 8, error));
    CHECK(random.size() == 8);
}

}  // namespace

int main() {
    test_key_file_text();
    test_key_file_io();
    test_mock_internal_auth();
    test_helpers();
    std::cout << "PAM checks: " << g_checks << ", failures: " << g_failures << "\n";
    return g_failures == 0 ? 0 : 1;
}
