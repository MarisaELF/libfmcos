#include "login_card.hpp"

#include "fmcos/commands.hpp"
#include "fmcos/highlevel.hpp"
#include "fmcos/pcsc.hpp"

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <map>
#include <pwd.h>
#include <set>
#include <sstream>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

using namespace fmcos;
using namespace fmcos_login;

namespace {

struct ParsedArgs {
    std::map<std::string, std::string> options;
    bool show_key = false;
    bool help = false;
    std::vector<std::string> positional;
};

void print_usage(std::ostream& out) {
    out << "用法: fmcos-login-card [全局选项] <命令> [命令选项]\n"
           "\n"
           "管理基于 FMCOS INTERNAL AUTHENTICATE 的刷卡登录卡。密钥文件保存在\n"
           "<用户家目录>/.fmcos-login/key（归属目标用户所有，0700/0600）。\n"
           "目标用户本人可直接运行；root 可代为管理任意用户。\n"
           "\n"
           "全局选项:\n"
           "  -b, --backend <pcsc|pn532>  读卡器后端（默认 pcsc）\n"
           "      --reader <name>         PC/SC 读卡器名称（默认第一个）\n"
           "      --device <path>         PN532 串口设备（默认 /dev/ttyUSB0）\n"
           "\n"
           "命令:\n"
           "  provision --user <name> [--key-id 09] [--key <hex>] [--aid <hex>|--fid <FID>]\n"
           "             [--key-type 30] [--usage F0] [--change FA] [--version 01] [--algorithm 01]\n"
           "             [--mode auto|add|update] [--admin-key-id 00 --admin-key <hex>]\n"
           "      生成（或使用指定）登录密钥，写入卡片并保存到用户家目录。\n"
           "  verify --user <name>\n"
           "      使用用户家目录中的密钥对卡片做内部认证挑战应答验证。\n"
           "  show --user <name> [--show-key]\n"
           "      显示登录卡密钥文件元数据；--show-key 才显示密钥明文。\n"
           "  remove --user <name>\n"
           "      删除用户家目录中的登录卡密钥文件（不会清除卡内密钥）。\n"
           "  list\n"
           "      列出系统中已配置登录卡密钥的用户。\n"
           "\n"
           "示例:\n"
           "  sudo fmcos-login-card provision --user alice --admin-key-id 00 \\\n"
           "       --admin-key 0011223344556677\n"
           "  sudo fmcos-login-card verify --user alice\n";
}

bool parse_byte_hex(const std::string& text, uint8_t& out, const char* what,
                    std::string& error) {
    std::string t = text;
    if (t.size() > 2 && t[0] == '0' && (t[1] == 'x' || t[1] == 'X')) t = t.substr(2);
    auto bytes = try_from_hex(t);
    if (!bytes.has_value() || bytes->size() != 1) {
        error = std::string(what) + " 需要单字节十六进制: " + text;
        return false;
    }
    out = (*bytes)[0];
    return true;
}

bool parse_fid_hex(const std::string& text, uint16_t& out, std::string& error) {
    auto bytes = try_from_hex(text);
    if (!bytes.has_value() || bytes->size() != 2) {
        error = "FID 需要 2 字节十六进制: " + text;
        return false;
    }
    out = read_be16(bytes->data());
    return true;
}

bool parse_bytes_hex(const std::string& text, Bytes& out, const char* what,
                     std::string& error) {
    auto bytes = try_from_hex(text);
    if (!bytes.has_value() || bytes->empty()) {
        error = std::string(what) + " 需要十六进制数据: " + text;
        return false;
    }
    out = *bytes;
    return true;
}

bool parse_args(int argc, char** argv, ParsedArgs& out, std::string& error) {
    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "-h" || a == "--help") {
            out.help = true;
            continue;
        }
        if (a == "--show-key") {
            out.show_key = true;
            continue;
        }
        if (a == "-b") {
            if (i + 1 >= argc) {
                error = "-b 缺少参数";
                return false;
            }
            out.options["backend"] = argv[++i];
            continue;
        }
        if (a.rfind("--", 0) == 0) {
            std::string name = a.substr(2);
            if (name.empty()) {
                error = "空选项";
                return false;
            }
            if (i + 1 >= argc) {
                error = a + " 缺少参数";
                return false;
            }
            out.options[name] = argv[++i];
            continue;
        }
        out.positional.push_back(a);
    }
    return true;
}

const std::string* option(const ParsedArgs& args, const std::string& key) {
    auto it = args.options.find(key);
    return it == args.options.end() ? nullptr : &it->second;
}

bool require_user(const ParsedArgs& args, UserInfo& info, std::string& error) {
    const std::string* u = option(args, "user");
    if (!u || u->empty()) {
        //error = "缺少 --user <用户名>";
        return user_info(std::string(getlogin()), info, error);
    }
    return user_info(*u, info, error);
}

bool check_manage_permission(const UserInfo& info, std::string& error) {
    if (geteuid() != 0 && geteuid() != info.uid) {
        error = "需要 root 或目标用户本人操作 " + info.name + " 的登录卡密钥";
        return false;
    }
    return true;
}

TransportOptions transport_options(const ParsedArgs& args) {
    TransportOptions t;
    if (const auto* v = option(args, "backend")) t.backend = *v;
    if (const auto* v = option(args, "reader")) t.reader = *v;
    if (const auto* v = option(args, "device")) t.device = *v;
    return t;
}

std::string aid_or_fid(const LoginCardConfig& cfg) {
    if (!cfg.aid.empty()) return "aid=" + to_hex(cfg.aid, false, false);
    char buf[16];
    std::snprintf(buf, sizeof(buf), "fid=%04X", static_cast<unsigned>(cfg.fid));
    return buf;
}

int cmd_provision(const ParsedArgs& args, const TransportOptions& transport) {
    std::string error;
    UserInfo info;
    if (!require_user(args, info, error)) {
        std::cerr << "错误: " << error << "\n";
        return 1;
    }
    if (!check_manage_permission(info, error)) {
        std::cerr << "错误: " << error << "\n";
        return 1;
    }

    LoginCardConfig cfg;
    if (const auto* v = option(args, "key-id")) {
        if (!parse_byte_hex(*v, cfg.key_id, "--key-id", error)) {
            std::cerr << "错误: " << error << "\n";
            return 1;
        }
    }
    if (const auto* v = option(args, "key-type")) {
        if (!parse_byte_hex(*v, cfg.key_type, "--key-type", error)) {
            std::cerr << "错误: " << error << "\n";
            return 1;
        }
    }
    if (const auto* v = option(args, "usage")) {
        if (!parse_byte_hex(*v, cfg.usage_rights, "--usage", error)) {
            std::cerr << "错误: " << error << "\n";
            return 1;
        }
    }
    if (const auto* v = option(args, "change")) {
        if (!parse_byte_hex(*v, cfg.change_rights, "--change", error)) {
            std::cerr << "错误: " << error << "\n";
            return 1;
        }
    }
    if (const auto* v = option(args, "version")) {
        if (!parse_byte_hex(*v, cfg.key_version, "--version", error)) {
            std::cerr << "错误: " << error << "\n";
            return 1;
        }
    }
    if (const auto* v = option(args, "algorithm")) {
        if (!parse_byte_hex(*v, cfg.algorithm_id, "--algorithm", error)) {
            std::cerr << "错误: " << error << "\n";
            return 1;
        }
    }

    const auto* aid_opt = option(args, "aid");
    const auto* fid_opt = option(args, "fid");
    if (aid_opt) {
        if (!parse_bytes_hex(*aid_opt, cfg.aid, "--aid", error)) {
            std::cerr << "错误: " << error << "\n";
            return 1;
        }
        if (cfg.aid.size() > 16) {
            std::cerr << "错误: --aid 不能超过 16 字节\n";
            return 1;
        }
    } else if (fid_opt) {
        cfg.aid.clear();
    } else {
        cfg.aid = from_hex("A00000000386980701");
    }
    if (fid_opt) {
        if (!parse_fid_hex(*fid_opt, cfg.fid, error)) {
            std::cerr << "错误: " << error << "\n";
            return 1;
        }
        cfg.has_fid = true;
    }

    if (const auto* v = option(args, "key")) {
        if (!parse_bytes_hex(*v, cfg.key, "--key", error)) {
            std::cerr << "错误: " << error << "\n";
            return 1;
        }
    } else {
        if (!generate_random_bytes(cfg.key, 8, error)) {
            std::cerr << "错误: " << error << "\n";
            return 1;
        }
    }
    if (!validate_config(cfg, error)) {
        std::cerr << "错误: " << error << "\n";
        return 1;
    }

    std::string mode = "auto";
    if (const auto* v = option(args, "mode")) mode = *v;
    if (mode != "auto" && mode != "add" && mode != "update") {
        std::cerr << "错误: --mode 必须为 auto/add/update\n";
        return 1;
    }

    uint8_t admin_key_id = 0;
    Bytes admin_key;
    bool has_admin_key = false;
    if (const auto* v = option(args, "admin-key-id")) {
        if (!parse_byte_hex(*v, admin_key_id, "--admin-key-id", error)) {
            std::cerr << "错误: " << error << "\n";
            return 1;
        }
    }
    if (const auto* v = option(args, "admin-key")) {
        if (!parse_bytes_hex(*v, admin_key, "--admin-key", error)) {
            std::cerr << "错误: " << error << "\n";
            return 1;
        }
        if (admin_key.size() != 8 && admin_key.size() != 16 && admin_key.size() != 24) {
            std::cerr << "错误: --admin-key 长度必须为 8/16/24 字节\n";
            return 1;
        }
        has_admin_key = true;
    }

    bool card_ok = with_card_transport(
        transport,
        [&](Card& card, std::string& e) -> bool {
            if (!select_login_application(card, cfg, e)) return false;
            if (has_admin_key) {
                auto auth = external_authenticate_with_key(card, admin_key_id, admin_key);
                if (!auth.success()) {
                    e = "外部认证失败: " + status_word_name(auth.authenticate.sw());
                    return false;
                }
            }
            KeyRecord rec;
            rec.type = cfg.key_type;
            rec.usage_rights = cfg.usage_rights;
            rec.change_rights = cfg.change_rights;
            rec.key_version = cfg.key_version;
            rec.algorithm_id = cfg.algorithm_id;
            rec.key = cfg.key;
            if (mode == "add" || mode == "auto") {
                auto add = add_key(card, cfg.key_id, rec);
                if (add.ok()) return true;
                if (mode == "add") {
                    e = "WRITE KEY (add) 失败: " + status_word_name(add.sw());
                    return false;
                }
                auto upd = update_key(card, cfg.key_id, rec);
                if (upd.ok()) return true;
                e = "WRITE KEY (add) 失败: " + status_word_name(add.sw()) +
                    "；改为 update 也失败: " + status_word_name(upd.sw());
                return false;
            }
            auto upd = update_key(card, cfg.key_id, rec);
            if (upd.ok()) return true;
            e = "WRITE KEY (update) 失败: " + status_word_name(upd.sw());
            return false;
        },
        error);
    if (!card_ok) {
        std::cerr << "失败: " << error << "\n";
        return 1;
    }

    if (!save_key_file_for_user(info.home, info.uid, info.gid, cfg, error)) {
        std::cerr << "警告: 已写入卡片，但保存本机密钥文件失败: " << error << "\n";
        std::cout << "key_hex=" << to_hex(cfg.key) << "\n";
        return 1;
    }

    std::cout << "success=true\n"
              << "user=" << info.name << "\n"
              << "key_id=" << to_hex(Bytes{cfg.key_id}, false, true) << "\n"
              << "key_type=" << to_hex(Bytes{cfg.key_type}, false, true) << "\n"
              << aid_or_fid(cfg) << "\n"
              << "key_file=" << key_file_path_for_home(info.home) << "\n";
    if (args.show_key) std::cout << "key=" << to_hex(cfg.key) << "\n";
    else std::cout << "key=<hidden; use show --show-key to display>\n";
    return 0;
}

int cmd_verify(const ParsedArgs& args, const TransportOptions& transport) {
    std::string error;
    UserInfo info;
    if (!require_user(args, info, error)) {
        std::cerr << "错误: " << error << "\n";
        return 1;
    }
    if (!check_manage_permission(info, error)) {
        std::cerr << "错误: " << error << "\n";
        return 1;
    }
    LoginCardConfig cfg;
    std::string key_file = key_file_path_for_home(info.home);
    if (!load_key_file(key_file, cfg, info.uid, error)) {
        std::cerr << "错误: " << error << "\n";
        return 1;
    }
    bool ok = with_card_transport(
        transport,
        [&](Card& card, std::string& e) -> bool { return verify_login_card(card, cfg, e); },
        error);
    std::cout << "success=" << (ok ? "true" : "false") << "\n"
              << "user=" << info.name << "\n"
              << "key_id=" << to_hex(Bytes{cfg.key_id}, false, true) << "\n"
              << aid_or_fid(cfg) << "\n";
    if (!ok) std::cout << "error=" << error << "\n";
    return ok ? 0 : 1;
}

int cmd_show(const ParsedArgs& args) {
    std::string error;
    UserInfo info;
    if (!require_user(args, info, error)) {
        std::cerr << "错误: " << error << "\n";
        return 1;
    }
    if (!check_manage_permission(info, error)) {
        std::cerr << "错误: " << error << "\n";
        return 1;
    }
    LoginCardConfig cfg;
    std::string key_file = key_file_path_for_home(info.home);
    if (!load_key_file(key_file, cfg, info.uid, error)) {
        std::cerr << "错误: " << error << "\n";
        return 1;
    }
    std::cout << "user=" << info.name << "\n"
              << "key_file=" << key_file << "\n"
              << "key_id=" << to_hex(Bytes{cfg.key_id}, false, true) << "\n"
              << "key_type=" << to_hex(Bytes{cfg.key_type}, false, true) << "\n"
              << aid_or_fid(cfg) << "\n"
              << "usage_rights=" << to_hex(Bytes{cfg.usage_rights}, false, true) << "\n"
              << "change_rights=" << to_hex(Bytes{cfg.change_rights}, false, true) << "\n"
              << "key_version=" << to_hex(Bytes{cfg.key_version}, false, true) << "\n"
              << "algorithm_id=" << to_hex(Bytes{cfg.algorithm_id}, false, true) << "\n"
              << "key_length=" << cfg.key.size() << "\n";
    if (args.show_key) std::cout << "key=" << to_hex(cfg.key) << "\n";
    else std::cout << "key=<hidden; use --show-key to display>\n";
    return 0;
}

int cmd_remove(const ParsedArgs& args) {
    std::string error;
    UserInfo info;
    if (!require_user(args, info, error)) {
        std::cerr << "错误: " << error << "\n";
        return 1;
    }
    if (!check_manage_permission(info, error)) {
        std::cerr << "错误: " << error << "\n";
        return 1;
    }
    if (!remove_key_file_for_user(info.home, info.uid, error)) {
        std::cerr << "错误: " << error << "\n";
        return 1;
    }
    std::cout << "success=true\nuser=" << info.name << "\nremoved="
              << key_file_path_for_home(info.home) << "\n";
    return 0;
}

int cmd_list() {
    if (geteuid() != 0) {
        std::cerr << "错误: list 需要 root 权限（请使用 sudo）\n";
        return 1;
    }
    std::set<std::string> seen;
    int count = 0;
    setpwent();
    while (struct passwd* pw = getpwent()) {
        if (!pw->pw_name || !pw->pw_dir || !*pw->pw_dir) continue;
        std::string name = pw->pw_name;
        if (!seen.insert(name).second) continue;
        std::string path = key_file_path_for_home(pw->pw_dir);
        struct stat st {};
        if (lstat(path.c_str(), &st) != 0) continue;
        LoginCardConfig cfg;
        std::string error;
        if (!load_key_file(path, cfg, pw->pw_uid, error)) {
            std::cout << name << " key_file=" << path << " error=" << error << "\n";
            continue;
        }
        std::cout << name << " key_id=" << to_hex(Bytes{cfg.key_id}, false, true)
                  << " " << aid_or_fid(cfg) << " key_file=" << path << "\n";
        ++count;
    }
    endpwent();
    std::cout << "count=" << count << "\n";
    return 0;
}

}  // namespace

int main(int argc, char** argv) {
    ParsedArgs args;
    std::string error;
    if (!parse_args(argc, argv, args, error)) {
        std::cerr << "错误: " << error << "\n";
        print_usage(std::cerr);
        return 2;
    }
    if (args.help || args.positional.empty()) {
        print_usage(args.help ? std::cout : std::cerr);
        return args.help ? 0 : 2;
    }
    const std::string& cmd = args.positional[0];
    TransportOptions transport = transport_options(args);
    if (cmd == "provision" || cmd == "enroll") return cmd_provision(args, transport);
    if (cmd == "verify" || cmd == "check") return cmd_verify(args, transport);
    if (cmd == "show" || cmd == "status") return cmd_show(args);
    if (cmd == "remove" || cmd == "delete") return cmd_remove(args);
    if (cmd == "list") return cmd_list();
    std::cerr << "错误: 未知命令: " << cmd << "\n";
    print_usage(std::cerr);
    return 2;
}
