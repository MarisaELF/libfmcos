#pragma once

#include "fmcos/commands.hpp"
#include "fmcos/transport.hpp"
#include "fmcos/types.hpp"

#include <cstdint>
#include <functional>
#include <string>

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

/** 默认密钥文件路径：<home>/.fmcos-login/key。 */
std::string key_file_path_for_home(const std::string& home);

/** 由用户名查询 passwd 得到家目录；失败时填写 error。 */
bool user_home_dir(const std::string& user, std::string& home, std::string& error);

/** 校验配置字段（密钥长度、key_id、aid 长度等）。 */
bool validate_config(const LoginCardConfig& cfg, std::string& error);

/** 序列化/解析用户家目录中的密钥文件。 */
std::string serialize_key_file(const LoginCardConfig& cfg);
bool parse_key_file(const std::string& text, LoginCardConfig& cfg, std::string& error);

/**
 * 读取密钥文件。require_root_owned=true 时会检查文件及父目录均为 root 所有、
 * 且组/其他用户无任何权限，并拒绝符号链接；PAM 模块必须使用该模式。
 */
bool load_key_file(const std::string& path, LoginCardConfig& cfg,
                   bool require_root_owned, std::string& error);

/** 以 root 身份安全保存到 <home>/.fmcos-login/key（目录/文件 root:root 0700/0600）。 */
bool save_key_file_secure(const std::string& home, const LoginCardConfig& cfg,
                          std::string& error);

/** 以 root 身份删除密钥文件（并尝试删除空目录）。 */
bool remove_key_file_secure(const std::string& home, std::string& error);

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

/** 按 TransportOptions 连接读卡器并执行 fn(card, error)。 */
bool with_card_transport(const TransportOptions& options,
                         const std::function<bool(fmcos::Card&, std::string&)>& fn,
                         std::string& error);

}  // namespace fmcos_login
