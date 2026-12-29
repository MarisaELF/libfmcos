#pragma once

#include "fmcos/commands.hpp"
#include "fmcos/transport.hpp"
#include "fmcos/types.hpp"

#include <cstdint>
#include <functional>
#include <string>
#include <sys/types.h>

namespace fmcos_login {

using fmcos::Bytes;

struct LoginCardConfig {
    uint8_t key_id = 0x09;
    Bytes aid;                 // 如果非空，优先按 DF 名称选择应用
    bool has_fid = false;      // aid 为空或选择失败时可按 FID 选择
    uint16_t fid = 0x3F01;
    uint8_t key_type = 0x30;   // 30: 内部认证加密密钥
    uint8_t usage_rights = 0xF0;
    uint8_t change_rights = 0xFA;
    uint8_t key_version = 0x01;
    uint8_t algorithm_id = 0x01;
    Bytes key;                 // 8 / 16 / 24 字节
};

struct TransportOptions {
    std::string backend = "pcsc";  // pcsc 或 pn532
    std::string reader;            // PC/SC 读卡器名称，空表示第一个
    std::string device = "/dev/ttyUSB0";  // PN532 串口
};

struct UserInfo {
    std::string name;
    std::string home;
    uid_t uid = 0;
    gid_t gid = 0;
};

/** 默认密钥文件路径：<home>/.fmcos-login/key。 */
std::string key_file_path_for_home(const std::string& home);

/** 由用户名查询 passwd 得到家目录、uid、gid；失败时填写 error。 */
bool user_info(const std::string& user, UserInfo& info, std::string& error);

/** 由用户名查询家目录的兼容封装。 */
bool user_home_dir(const std::string& user, std::string& home, std::string& error);

/** 校验配置字段（密钥长度、key_id、aid 长度等）。 */
bool validate_config(const LoginCardConfig& cfg, std::string& error);

/** 序列化/解析用户家目录中的密钥文件。 */
std::string serialize_key_file(const LoginCardConfig& cfg);
bool parse_key_file(const std::string& text, LoginCardConfig& cfg, std::string& error);

/**
 * 读取密钥文件。要求文件为普通文件（拒绝符号链接）、属主为 expected_owner，
 * 且文件及父目录对组/其他用户无任何权限。PAM 模块使用目标用户的 uid 调用。
 */
bool load_key_file(const std::string& path, LoginCardConfig& cfg,
                   uid_t expected_owner, std::string& error);

/**
 * 保存到 <home>/.fmcos-login/key。目录和文件权限为 0700/0600，属主为 uid/gid。
 * root 可以为任意用户保存；普通用户只能为本人保存。若已有目录为旧版本的
 * root 所有目录，root 会将其迁移为 uid/gid 所有。
 */
bool save_key_file_for_user(const std::string& home, uid_t uid, gid_t gid,
                            const LoginCardConfig& cfg, std::string& error);

/** 删除密钥文件（并尝试删除空目录）。root 或目标用户本人可执行。 */
bool remove_key_file_for_user(const std::string& home, uid_t uid, std::string& error);

/** 用 /dev/urandom 生成随机字节。 */
bool generate_random_bytes(Bytes& out, size_t count, std::string& error);

/** 选择 MF 后再选择密钥所在应用（优先 aid，其次 fid）。 */
bool select_login_application(fmcos::Card& card, const LoginCardConfig& cfg,
                              std::string& error);

/**
 * 内部认证挑战应答校验：随机数挑战由调用者给出（8 字节），卡片以
 * INTERNAL AUTHENTICATE (P1=00 加密) 返回 DES/3DES 加密结果，主机用密钥复算。
 */
bool verify_login_challenge(fmcos::Card& card, const LoginCardConfig& cfg,
                            const fmcos::Bytes& challenge, std::string& error);

/** 自动生成 8 字节随机挑战并校验登录卡。 */
bool verify_login_card(fmcos::Card& card, const LoginCardConfig& cfg,
                       std::string& error);

enum class TransportOutcome {
    Success,  // 卡片已连接且回调返回 true
    NoCard,   // 读卡器可用但当前未检测到卡片（可提示用户刷卡后重试）
    Error,    // 读卡器错误或回调失败（如认证不匹配）
};

/** 按 TransportOptions 连接读卡器并执行 fn(card, error)，返回细分结果。 */
TransportOutcome with_card_transport_ex(
    const TransportOptions& options,
    const std::function<bool(fmcos::Card&, std::string&)>& fn,
    std::string& error);

/** with_card_transport_ex(...) == TransportOutcome::Success 的便捷封装。 */
bool with_card_transport(const TransportOptions& options,
                         const std::function<bool(fmcos::Card&, std::string&)>& fn,
                         std::string& error);

}  // namespace fmcos_login
