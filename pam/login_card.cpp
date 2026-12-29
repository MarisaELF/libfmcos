#include "login_card.hpp"

#include "fmcos/crypto.hpp"
#include "fmcos/pcsc.hpp"
#include "fmcos/pn532.hpp"

#include <cerrno>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <fcntl.h>
#include <iostream>
#include <pwd.h>
#include <sstream>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

namespace fmcos_login {

namespace {

std::string trim(const std::string& s) {
    size_t begin = 0;
    while (begin < s.size() &&
           (s[begin] == ' ' || s[begin] == '\t' || s[begin] == '\r' || s[begin] == '\n')) {
        ++begin;
    }
    size_t end = s.size();
    while (end > begin &&
           (s[end - 1] == ' ' || s[end - 1] == '\t' || s[end - 1] == '\r' ||
            s[end - 1] == '\n')) {
        --end;
    }
    return s.substr(begin, end - begin);
}

bool parse_hex_byte(const std::string& text, uint8_t& out, const char* name,
                    std::string& error) {
    std::string t = text;
    if (t.size() > 2 && t[0] == '0' && (t[1] == 'x' || t[1] == 'X')) t = t.substr(2);
    auto bytes = fmcos::try_from_hex(t);
    if (!bytes.has_value() || bytes->size() != 1) {
        error = std::string("密钥文件字段 ") + name + " 不是单字节十六进制: " + text;
        return false;
    }
    out = (*bytes)[0];
    return true;
}

bool parse_hex_bytes(const std::string& text, fmcos::Bytes& out, const char* name,
                     std::string& error) {
    auto bytes = fmcos::try_from_hex(text);
    if (!bytes.has_value() || bytes->empty()) {
        error = std::string("密钥文件字段 ") + name + " 不是有效的十六进制: " + text;
        return false;
    }
    out = *bytes;
    return true;
}

std::string dirname_of(const std::string& path) {
    size_t pos = path.find_last_of('/');
    if (pos == std::string::npos) return ".";
    if (pos == 0) return "/";
    return path.substr(0, pos);
}

bool check_secure_dir(const std::string& dir, uid_t expected_owner,
                      bool allow_legacy_root, std::string& error) {
    struct stat st {};
    if (lstat(dir.c_str(), &st) != 0) {
        error = "无法读取密钥目录 " + dir + ": " + std::strerror(errno);
        return false;
    }
    if (!S_ISDIR(st.st_mode)) {
        error = "密钥父路径不是目录: " + dir;
        return false;
    }
    bool owner_ok = (st.st_uid == expected_owner) ||
                    (allow_legacy_root && st.st_uid == 0);
    if (!owner_ok) {
        error = "密钥目录不属于目标用户 (uid " + std::to_string(expected_owner) +
                "): " + dir;
        return false;
    }
    if ((st.st_mode & 0077) != 0) {
        error = "密钥目录权限过宽（要求 0700）: " + dir;
        return false;
    }
    return true;
}

bool error_means_no_card(const std::string& message) {
    static const char* const tokens[] = {
        "SCARD_E_NO_SMARTCARD",
        "SCARD_W_REMOVED_CARD",
        "SCARD_E_UNKNOWN_CARD",
        "SCARD_E_NOT_READY",
        "no ISO14443A card present",
        "PN532 未检测到卡片",
    };
    for (const char* token : tokens) {
        if (message.find(token) != std::string::npos) return true;
    }
    return false;
}

bool write_all_fd(int fd, const std::string& data, std::string& error) {
    size_t off = 0;
    while (off < data.size()) {
        ssize_t n = write(fd, data.data() + off, data.size() - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            error = std::string("写密钥文件失败: ") + std::strerror(errno);
            return false;
        }
        off += static_cast<size_t>(n);
    }
    return true;
}

bool constant_time_equal(const fmcos::Bytes& a, const fmcos::Bytes& b) {
    if (a.size() != b.size()) return false;
    uint8_t diff = 0;
    for (size_t i = 0; i < a.size(); ++i) diff |= static_cast<uint8_t>(a[i] ^ b[i]);
    return diff == 0;
}

}  // namespace

std::string key_file_path_for_home(const std::string& home) {
    if (!home.empty() && home.back() == '/') return home + ".fmcos-login/key";
    return home + "/.fmcos-login/key";
}

bool user_info(const std::string& user, UserInfo& info, std::string& error) {
    if (user.empty()) {
        error = "用户名为空";
        return false;
    }
    errno = 0;
    struct passwd* pw = getpwnam(user.c_str());
    if (!pw) {
        error = "未知用户: " + user;
        return false;
    }
    if (!pw->pw_dir || !*pw->pw_dir) {
        error = "用户没有家目录: " + user;
        return false;
    }
    info.name = user;
    info.home = pw->pw_dir;
    info.uid = pw->pw_uid;
    info.gid = pw->pw_gid;
    return true;
}

bool user_home_dir(const std::string& user, std::string& home, std::string& error) {
    UserInfo info;
    if (!user_info(user, info, error)) return false;
    home = info.home;
    return true;
}

bool validate_config(const LoginCardConfig& cfg, std::string& error) {
    if (cfg.key_id == 0xFF) {
        error = "密钥标识不能为 FF";
        return false;
    }
    if (cfg.key.size() != 8 && cfg.key.size() != 16 && cfg.key.size() != 24) {
        error = "登录密钥长度必须为 8/16/24 字节";
        return false;
    }
    if (!cfg.aid.empty() && cfg.aid.size() > 16) {
        error = "应用名称超过 16 字节";
        return false;
    }
    if (cfg.aid.empty() && !cfg.has_fid) {
        error = "必须提供应用名称 (aid) 或 FID";
        return false;
    }
    return true;
}

std::string serialize_key_file(const LoginCardConfig& cfg) {
    std::ostringstream out;
    out << "# fmcos login card key file (version=1)\n"
        << "# 由 fmcos-login-card 管理；归属目标用户所有且权限为 0600。\n"
        << "version=1\n"
        << "key_id=" << fmcos::to_hex(fmcos::Bytes{cfg.key_id}, false, true) << "\n"
        << "key_type=" << fmcos::to_hex(fmcos::Bytes{cfg.key_type}, false, true) << "\n"
        << "usage_rights=" << fmcos::to_hex(fmcos::Bytes{cfg.usage_rights}, false, true)
        << "\n"
        << "change_rights=" << fmcos::to_hex(fmcos::Bytes{cfg.change_rights}, false, true)
        << "\n"
        << "key_version=" << fmcos::to_hex(fmcos::Bytes{cfg.key_version}, false, true)
        << "\n"
        << "algorithm_id=" << fmcos::to_hex(fmcos::Bytes{cfg.algorithm_id}, false, true)
        << "\n";
    if (!cfg.aid.empty()) {
        out << "aid=" << fmcos::to_hex(cfg.aid, false, false) << "\n";
    } else if (cfg.has_fid) {
        out << "fid=" << fmcos::to_hex(fmcos::be16(cfg.fid), false, true) << "\n";
    }
    out << "key=" << fmcos::to_hex(cfg.key, false, false) << "\n";
    return out.str();
}

bool parse_key_file(const std::string& text, LoginCardConfig& cfg, std::string& error) {
    LoginCardConfig parsed;
    parsed.aid.clear();
    parsed.has_fid = false;
    parsed.key.clear();
    bool saw_key_id = false;
    bool saw_key = false;
    bool saw_target = false;

    std::istringstream input(text);
    std::string line;
    int line_no = 0;
    while (std::getline(input, line)) {
        ++line_no;
        std::string s = trim(line);
        if (s.empty() || s[0] == '#') continue;
        size_t eq = s.find('=');
        if (eq == std::string::npos) {
            error = "密钥文件第 " + std::to_string(line_no) + " 行缺少 '='";
            return false;
        }
        std::string name = trim(s.substr(0, eq));
        std::string value = trim(s.substr(eq + 1));
        if (name == "version") {
            if (value != "1") {
                error = "不支持的密钥文件版本: " + value;
                return false;
            }
        } else if (name == "key_id") {
            if (!parse_hex_byte(value, parsed.key_id, "key_id", error)) return false;
            saw_key_id = true;
        } else if (name == "key_type") {
            if (!parse_hex_byte(value, parsed.key_type, "key_type", error)) return false;
        } else if (name == "usage_rights") {
            if (!parse_hex_byte(value, parsed.usage_rights, "usage_rights", error)) return false;
        } else if (name == "change_rights") {
            if (!parse_hex_byte(value, parsed.change_rights, "change_rights", error)) return false;
        } else if (name == "key_version") {
            if (!parse_hex_byte(value, parsed.key_version, "key_version", error)) return false;
        } else if (name == "algorithm_id") {
            if (!parse_hex_byte(value, parsed.algorithm_id, "algorithm_id", error)) return false;
        } else if (name == "aid") {
            fmcos::Bytes aid;
            if (!parse_hex_bytes(value, aid, "aid", error)) return false;
            if (aid.size() > 16) {
                error = "密钥文件 aid 超过 16 字节";
                return false;
            }
            parsed.aid = aid;
            parsed.has_fid = false;
            saw_target = true;
        } else if (name == "fid") {
            fmcos::Bytes fid;
            if (!parse_hex_bytes(value, fid, "fid", error)) return false;
            if (fid.size() != 2) {
                error = "密钥文件 fid 必须为 2 字节";
                return false;
            }
            parsed.fid = fmcos::read_be16(fid.data());
            parsed.aid.clear();
            parsed.has_fid = true;
            saw_target = true;
        } else if (name == "key") {
            if (!parse_hex_bytes(value, parsed.key, "key", error)) return false;
            saw_key = true;
        } else {
            // 忽略未知字段，便于未来扩展。
        }
    }

    if (!saw_key_id) {
        error = "密钥文件缺少 key_id";
        return false;
    }
    if (!saw_key) {
        error = "密钥文件缺少 key";
        return false;
    }
    if (!saw_target) {
        error = "密钥文件缺少 aid 或 fid";
        return false;
    }
    if (!validate_config(parsed, error)) return false;
    cfg = parsed;
    return true;
}

bool load_key_file(const std::string& path, LoginCardConfig& cfg,
                   uid_t expected_owner, std::string& error) {
    int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) {
        error = "无法打开密钥文件 " + path + ": " + std::strerror(errno);
        return false;
    }
    struct stat st {};
    if (fstat(fd, &st) != 0) {
        error = std::string("fstat 密钥文件失败: ") + std::strerror(errno);
        close(fd);
        return false;
    }
    if (!S_ISREG(st.st_mode)) {
        error = "密钥文件不是普通文件: " + path;
        close(fd);
        return false;
    }
    if (st.st_size <= 0 || st.st_size > 8192) {
        error = "密钥文件大小异常: " + path;
        close(fd);
        return false;
    }
    if (st.st_uid != expected_owner) {
        error = "密钥文件必须属于目标用户 (uid " +
                std::to_string(expected_owner) + "): " + path;
        close(fd);
        return false;
    }
    if ((st.st_mode & 0077) != 0) {
        error = "密钥文件权限过宽（要求 0600）: " + path;
        close(fd);
        return false;
    }
    std::string content;
    char buf[512];
    while (true) {
        ssize_t n = read(fd, buf, sizeof(buf));
        if (n < 0) {
            if (errno == EINTR) continue;
            error = std::string("读取密钥文件失败: ") + std::strerror(errno);
            close(fd);
            return false;
        }
        if (n == 0) break;
        content.append(buf, static_cast<size_t>(n));
        if (content.size() > 8192) {
            error = "密钥文件过大: " + path;
            close(fd);
            return false;
        }
    }
    close(fd);
    if (!check_secure_dir(dirname_of(path), expected_owner, false, error)) return false;
    return parse_key_file(content, cfg, error);
}

bool save_key_file_for_user(const std::string& home, uid_t uid, gid_t gid,
                            const LoginCardConfig& cfg, std::string& error) {
    bool is_root = (geteuid() == 0);
    if (!is_root && geteuid() != uid) {
        error = "保存该用户的登录卡密钥需要 root 或目标用户本人";
        return false;
    }
    if (!validate_config(cfg, error)) return false;
    if (home.empty() || home[0] != '/') {
        error = "无效的家目录: " + home;
        return false;
    }
    std::string dir = home;
    if (dir.back() == '/') dir += ".fmcos-login";
    else dir += "/.fmcos-login";

    struct stat st {};
    if (lstat(dir.c_str(), &st) == 0) {
        if (!S_ISDIR(st.st_mode)) {
            error = "登录密钥目录路径不是目录: " + dir;
            return false;
        }
        if (st.st_uid != uid) {
            if (is_root && st.st_uid == 0) {
                // 兼容旧版本的 root 所有目录：迁移为目标用户所有。
                if (chown(dir.c_str(), uid, gid) != 0) {
                    error = std::string("无法设置密钥目录所有者: ") + std::strerror(errno);
                    return false;
                }
            } else {
                error = "已有登录密钥目录不属于目标用户，拒绝使用: " + dir;
                return false;
            }
        } else if (is_root && st.st_gid != gid) {
            if (chown(dir.c_str(), uid, gid) != 0) {
                error = std::string("无法设置密钥目录所有者: ") + std::strerror(errno);
                return false;
            }
        }
        if (chmod(dir.c_str(), 0700) != 0) {
            error = std::string("无法设置密钥目录权限: ") + std::strerror(errno);
            return false;
        }
    } else if (errno == ENOENT) {
        if (mkdir(dir.c_str(), 0700) != 0) {
            error = "无法创建密钥目录 " + dir + ": " + std::strerror(errno);
            return false;
        }
        if (is_root && chown(dir.c_str(), uid, gid) != 0) {
            error = std::string("无法设置密钥目录所有者: ") + std::strerror(errno);
            return false;
        }
        if (chmod(dir.c_str(), 0700) != 0) {
            error = std::string("无法设置密钥目录权限: ") + std::strerror(errno);
            return false;
        }
    } else {
        error = "无法检查密钥目录 " + dir + ": " + std::strerror(errno);
        return false;
    }

    std::string content = serialize_key_file(cfg);
    std::string target = dir + "/key";
    std::string temp = dir + "/.key.tmp." + std::to_string(static_cast<long>(getpid())) + "." +
                       std::to_string(static_cast<unsigned long>(time(nullptr)));
    int fd = open(temp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) {
        error = "无法创建临时密钥文件 " + temp + ": " + std::strerror(errno);
        return false;
    }
    bool ok = write_all_fd(fd, content, error);
    if (ok && is_root && fchown(fd, uid, gid) != 0) {
        error = std::string("无法设置密钥文件所有者: ") + std::strerror(errno);
        ok = false;
    }
    if (ok && fchmod(fd, 0600) != 0) {
        error = std::string("无法设置密钥文件权限: ") + std::strerror(errno);
        ok = false;
    }
    if (ok && !is_root) {
        struct stat fst {};
        if (fstat(fd, &fst) != 0 || fst.st_uid != uid) {
            error = "临时密钥文件所有者不是目标用户";
            ok = false;
        }
    }
    if (ok && fsync(fd) != 0) {
        error = std::string("同步密钥文件失败: ") + std::strerror(errno);
        ok = false;
    }
    if (close(fd) != 0 && ok) {
        error = std::string("关闭密钥文件失败: ") + std::strerror(errno);
        ok = false;
    }
    if (!ok) {
        unlink(temp.c_str());
        return false;
    }
    if (rename(temp.c_str(), target.c_str()) != 0) {
        error = "无法写入密钥文件 " + target + ": " + std::strerror(errno);
        unlink(temp.c_str());
        return false;
    }
    int dfd = open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dfd >= 0) {
        (void)fsync(dfd);
        close(dfd);
    }
    return true;
}

bool remove_key_file_for_user(const std::string& home, uid_t uid, std::string& error) {
    bool is_root = (geteuid() == 0);
    if (!is_root && geteuid() != uid) {
        error = "删除该用户的登录卡密钥需要 root 或目标用户本人";
        return false;
    }
    if (home.empty() || home[0] != '/') {
        error = "无效的家目录: " + home;
        return false;
    }
    std::string dir = home;
    if (dir.back() == '/') dir += ".fmcos-login";
    else dir += "/.fmcos-login";
    if (!check_secure_dir(dir, uid, is_root, error)) return false;
    std::string target = dir + "/key";
    struct stat st {};
    if (lstat(target.c_str(), &st) != 0) {
        if (errno == ENOENT) {
            error = "密钥文件不存在: " + target;
        } else {
            error = std::string("无法检查密钥文件: ") + std::strerror(errno);
        }
        return false;
    }
    if (!S_ISREG(st.st_mode)) {
        error = "密钥文件不是普通文件，拒绝删除: " + target;
        return false;
    }
    if (st.st_uid != uid && !(is_root && st.st_uid == 0)) {
        error = "密钥文件不属于目标用户，拒绝删除: " + target;
        return false;
    }
    if (unlink(target.c_str()) != 0) {
        error = "无法删除密钥文件 " + target + ": " + std::strerror(errno);
        return false;
    }
    (void)rmdir(dir.c_str());
    return true;
}

bool generate_random_bytes(Bytes& out, size_t count, std::string& error) {
    if (count == 0) {
        out.clear();
        return true;
    }
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        error = std::string("无法打开 /dev/urandom: ") + std::strerror(errno);
        return false;
    }
    out.assign(count, 0);
    size_t got = 0;
    while (got < count) {
        ssize_t n = read(fd, out.data() + got, count - got);
        if (n < 0) {
            if (errno == EINTR) continue;
            error = std::string("读取 /dev/urandom 失败: ") + std::strerror(errno);
            close(fd);
            return false;
        }
        if (n == 0) {
            error = "读取 /dev/urandom 意外结束";
            close(fd);
            return false;
        }
        got += static_cast<size_t>(n);
    }
    close(fd);
    return true;
}

bool select_login_application(fmcos::Card& card, const LoginCardConfig& cfg,
                              std::string& error) {
    auto mf = fmcos::select_mf(card);
    if (!mf.ok() && !mf.warning()) {
        error = "选择 MF 失败: " + fmcos::status_word_name(mf.sw());
        return false;
    }
    if (!cfg.aid.empty()) {
        auto r = fmcos::select_by_name(card, cfg.aid);
        if (r.ok() || r.warning()) return true;
        if (!cfg.has_fid) {
            error = "按名称选择应用失败: " + fmcos::status_word_name(r.sw());
            return false;
        }
    }
    if (cfg.has_fid) {
        auto r = fmcos::select_file_id(card, cfg.fid);
        if (r.ok() || r.warning()) return true;
        error = "按 FID 选择应用失败: " + fmcos::status_word_name(r.sw());
        return false;
    }
    error = "未配置应用选择方式";
    return false;
}

bool verify_login_challenge(fmcos::Card& card, const LoginCardConfig& cfg,
                            const fmcos::Bytes& challenge, std::string& error) {
    if (challenge.size() != 8) {
        error = "内部认证挑战长度必须为 8 字节";
        return false;
    }
    if (!validate_config(cfg, error)) return false;
    if (!select_login_application(card, cfg, error)) return false;
    auto r = fmcos::internal_authenticate(card, fmcos::InternalAuthMode::Encrypt, cfg.key_id,
                                          challenge);
    if (!r.ok()) {
        error = "INTERNAL AUTHENTICATE 失败: " + fmcos::status_word_name(r.sw());
        return false;
    }
    fmcos::Bytes expected;
    try {
        expected = fmcos::cipher_encrypt_block(cfg.key, challenge);
    } catch (const std::exception& e) {
        error = std::string("计算内部认证响应失败: ") + e.what();
        return false;
    }
    if (!constant_time_equal(r.result, expected)) {
        error = "内部认证响应不匹配";
        return false;
    }
    return true;
}

bool verify_login_card(fmcos::Card& card, const LoginCardConfig& cfg, std::string& error) {
    fmcos::Bytes challenge;
    if (!generate_random_bytes(challenge, 8, error)) return false;
    return verify_login_challenge(card, cfg, challenge, error);
}

TransportOutcome with_card_transport_ex(
    const TransportOptions& options,
    const std::function<bool(fmcos::Card&, std::string&)>& fn,
    std::string& error) {
    error.clear();
    try {
        if (options.backend == "pcsc") {
            fmcos::Pcsc pcsc;
            try {
                pcsc.connect(options.reader);
            } catch (const std::exception& e) {
                error = e.what();
                return error_means_no_card(error) ? TransportOutcome::NoCard
                                                  : TransportOutcome::Error;
            }
            try {
                fmcos::Card card(pcsc.transport());
                return fn(card, error) ? TransportOutcome::Success
                                       : TransportOutcome::Error;
            } catch (const std::exception& e) {
                error = e.what();
                return error_means_no_card(error) ? TransportOutcome::NoCard
                                                  : TransportOutcome::Error;
            }
        }
        if (options.backend == "pn532") {
            fmcos::Pn532 pn532;
            fmcos::Pn532::Options opt;
            opt.device = options.device;
            try {
                pn532.open(opt);
                pn532.sam_configuration();
                auto targets = pn532.list_passive_targets();
                if (targets.empty()) {
                    error = "PN532 未检测到卡片";
                    return TransportOutcome::NoCard;
                }
                fmcos::Card card(pn532.transport());
                bool ok = fn(card, error);
                pn532.release();
                return ok ? TransportOutcome::Success : TransportOutcome::Error;
            } catch (const std::exception& e) {
                error = e.what();
                return error_means_no_card(error) ? TransportOutcome::NoCard
                                                  : TransportOutcome::Error;
            }
        }
        error = "未知传输后端: " + options.backend + "（支持 pcsc/pn532）";
        return TransportOutcome::Error;
    } catch (const std::exception& e) {
        error = e.what();
        return TransportOutcome::Error;
    }
}

bool with_card_transport(const TransportOptions& options,
                         const std::function<bool(fmcos::Card&, std::string&)>& fn,
                         std::string& error) {
    return with_card_transport_ex(options, fn, error) == TransportOutcome::Success;
}

}  // namespace fmcos_login
