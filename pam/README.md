# pam_fmcos — FMCOS 登录卡 PAM 模块

通过 FMCOS 的 `INTERNAL AUTHENTICATE`（`00 88 00 <key-id> 08 <8 字节随机挑战>`）
实现“插卡/刷卡登录”：卡片使用保存在应用中的内部认证密钥（类型 `30` 等）对随机挑战做
DES/3DES 加密，主机用用户家目录中的同一密钥复算响应并以常量时间比较。卡片不接触用户
口令，也不保存主机随机数。

目录内容：

| 文件 | 说明 |
| --- | --- |
| `login_card.hpp` / `login_card.cpp` | 核心逻辑：密钥文件读写与安全检查、应用选择、挑战生成、内部认证校验、PC/SC/PN532 后端 |
| `pam_fmcos.cpp` | PAM 动态模块（`pam_fmcos.so`） |
| `fmcos_login_card.cpp` | 登录卡管理工具（`fmcos-login-card`） |
| `tests/test_login_card.cpp` | 基于 `MockCard` 的核心逻辑测试 |

## 构建与测试

```bash
cmake -S . -B build
cmake --build build -j --target pam_fmcos fmcos-login-card
# 生成 build/pam_fmcos.so 与 build/fmcos-login-card
ctest --test-dir build --output-on-failure -R fmcos-pam-tests
# 仅运行核心逻辑测试（不需要读卡器/root）
```

依赖：g++（C++17）、Linux PAM 开发头文件（`/usr/include/security/pam_*.h`）与 `libpam`。
PAM 模块使用仓库内自带的加密实现，运行期通过现有 `Pcsc` 后端 `dlopen("libpcsclite.so.1")`
访问 CCID 读卡器，或通过 `Pn532` 访问串口 PN532，不需要在构建时链接 PC/SC。
PAM 模块和管理工具包含 C++ 代码，安装环境需有对应的 `libstdc++`。

## 登录密钥文件

密钥保存在目标用户家目录：

```
<home>/.fmcos-login/key
```

文件示例：

```ini
# fmcos login card key file (version=1)
version=1
key_id=09
key_type=30
usage_rights=f0
change_rights=fa
key_version=01
algorithm_id=01
aid=a00000000386980701
key=a1a2a3a4a5a6a7a8
```

- 选择方式支持 `aid=<hex>`（按 DF 名称选择）和/或 `fid=<FID>`（按 FID 选择）；两者同时
  存在时优先按名称选择，失败后再按 FID 选择。至少需要一种。
- `key` 长度为 8 / 16 / 24 字节；8 字节使用单 DES，16/24 字节使用 3DES。
- 管理工具以 root 身份创建目录 `<home>/.fmcos-login`（`root:root 0700`）和文件 `key`
  （`root:root 0600`），写入时在同一目录创建临时文件、`fsync` 后原子 `rename`。
- PAM 模块以 root 运行时要求文件为普通文件（拒绝符号链接）、属主为 `root`、组/其他用户
  无任何权限，且父目录同样为 `root` 所有、组/其他无权限；否则拒绝认证并记录日志。
  普通用户直接运行管理工具 `show/verify/remove` 时无法读取 `key` 文件属于预期行为，
  请使用 `sudo`。

## 管理工具 `fmcos-login-card`

完整帮助：`fmcos-login-card --help`。全局选项：

- `-b, --backend <pcsc|pn532>`：读卡器后端，默认 `pcsc`
- `--reader <name>`：PC/SC 读卡器名称，空表示第一个可用读卡器
- `--device <path>`：PN532 串口设备，默认 `/dev/ttyUSB0`

### 发卡 / 绑定密钥到用户

```bash
sudo ./build/fmcos-login-card provision \
  --user alice \
  --key-id 09 \
  --aid A00000000386980701 \
  --admin-key-id 00 \
  --admin-key 0011223344556677
```

- 未指定 `--key` 时使用 `/dev/urandom` 生成 8 字节随机密钥；也可用 `--key <hex>` 指定
  8/16/24 字节密钥。
- 工具先选择 MF 和登录应用，再在需要时用 `--admin-key-id` / `--admin-key` 做外部认证，
  然后用 `WRITE KEY` 增/改登录密钥。
- `--mode auto`（默认）先尝试增加，失败后尝试修改；`--mode add` / `--mode update`
  可强制指定。修改现有密钥时长度和密钥类型必须与原记录一致。
- 默认密钥类型 `30`（内部认证加密），`--key-type` 可改；`--usage`、`--change`、
  `--version`、`--algorithm` 对应密钥记录字段。
- 写卡成功后保存密钥文件到用户家目录。输出默认隐藏密钥明文，需要时可加 `--show-key`。

### 验证与查看

```bash
sudo ./build/fmcos-login-card verify --user alice
sudo ./build/fmcos-login-card show --user alice
sudo ./build/fmcos-login-card show --user alice --show-key
sudo ./build/fmcos-login-card list
```

`verify` 会生成随机 8 字节挑战，选择登录应用并执行内部认证，比较卡片响应与本地密钥
复算结果。`remove` 仅删除本机用户家目录中的密钥文件，不会清除卡片内的密钥：

```bash
sudo ./build/fmcos-login-card remove --user alice
```

## 安装 PAM 模块

```bash
sudo install -D -m 0644 build/pam_fmcos.so \
  /lib/x86_64-linux-gnu/security/pam_fmcos.so
sudo install -D -m 0755 build/fmcos-login-card \
  /usr/local/sbin/fmcos-login-card
```

在需要启用刷卡登录的 PAM 服务（例如 `/etc/pam.d/gdm-password`、
`/etc/pam.d/system-auth`）中加入认证行。示例：

```pam
# 登录卡验证成功即可完成认证；失败则继续后续认证方式
auth    sufficient      pam_fmcos.so backend=pcsc debug
# 若只允许刷卡登录，可改为 required 并移除/调整其他 auth 行
# auth    required      pam_fmcos.so backend=pcsc reader="ACS ACR122U PICC Interface 00 00"
```

可用参数（`pam_fmcos.so` 行内以空格分隔）：

| 参数 | 说明 |
| --- | --- |
| `backend=pcsc` 或 `backend=pn532` | 传输后端，默认 `pcsc` |
| `reader=<名称>` | PC/SC 读卡器名称（名称含空格时注意 PAM 配置引用规则） |
| `device=/dev/ttyUSB0` | PN532 串口设备 |
| `keyfile=<路径>` | 覆盖默认 `<home>/.fmcos-login/key`；支持 `~/...` 展开到用户家目录 |
| `debug` | 向系统日志输出调试信息（成功/失败均会记录失败原因） |

PAM 模块的 `pam_sm_setcred` 与 `pam_sm_acct_mgmt` 直接返回 `PAM_SUCCESS`，不修改凭据。
认证失败原因（密钥文件权限错误、读卡器不可用、卡片响应不匹配等）会通过 `pam_syslog`
记录到认证日志（如 `/var/log/auth.log` 或 journald）。

## 安全注意事项

- 登录密钥文件必须以 root 身份管理；不要改为用户可写，否则用户可以伪造自己的登录卡
  密钥。
- 卡片和主机保存的是同一份对称密钥；发卡环境应可信，生产环境请使用自己的随机密钥，
  不要使用示例密钥。
- PAM 配置中 `sufficient` 表示刷卡成功即通过，失败时回退到口令等后续模块；如果安全策略
  要求只能刷卡，请使用 `required` 并清理其他认证路径。
- 若读卡器常驻，注意卡片未移走时其他用户在同一终端无法通过自己的密钥验证（挑战响应
  不匹配），应先移除卡片再尝试其他用户。
- `login_card` 使用 `/dev/urandom` 生成挑战；校验比较采用常量时间实现。
