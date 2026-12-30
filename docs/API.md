# libfmcos API 文档

本库是《新版 FMCOS 2.0 用户手册》第 7、8、9 章及表 1.1 命令的 C++17 封装（测试命令
`CALCULATE ROM CRC`、`WRITE/READ/INITIALIZE EEPROM`、`READ ROM` 除外）。所有命令均通过
`Card` 绑定的 APDU 传输回调与卡片交互，返回结构体把状态字、原始数据及命令字段分开包装。

- 命名空间：`fmcos`
- 头文件目录：`include/fmcos/`
- 静态库：`build/libfmcos.a`
- 依赖：仅 C++17 标准库和标准 C 库；Linux 下 PN532/PCSC 所需的链接参数由 CMake 处理
- 不依赖任何加密库或 JSON 库，DES/3DES/MAC 和 JSON 序列化均在本库内实现。

## 1. 核心类型（`types.hpp`）

```cpp
using Bytes = std::vector<uint8_t>;

std::string to_hex(const Bytes& data, bool spaced = false, bool upper = false);
Bytes from_hex(std::string_view text);          // 忽略空白、':'、'-'、'_'
std::optional<Bytes> try_from_hex(std::string_view text);

uint16_t read_be16(const uint8_t* p);
uint32_t read_be24(const uint8_t* p);
uint32_t read_be32(const uint8_t* p);
Bytes be16(uint16_t value);
Bytes be24(uint32_t value);
Bytes be32(uint32_t value);

std::string bytes_to_string(const Bytes& data);
Bytes string_to_bytes(std::string_view text);

Bytes bcd_date(int year, int month, int day);       // YYYYMMDD -> 4 字节压缩 BCD
Bytes bcd_time(int hour, int minute, int second);  // HHMMSS   -> 3 字节压缩 BCD
```

### ApduResponse / CommandResponse

| 成员/方法 | 说明 |
| --- | --- |
| `sw1`, `sw2` | 状态字 |
| `data` | 去掉 SW1/SW2 后的响应数据；在 `CommandResponse` 中是解析命令字段前的原始数据 |
| `sw()` | 组合状态字 |
| `ok()` | `9000` |
| `warning()` | `62xx` |
| `verify_failed()` | `63Cx`；`remaining_tries()` 返回剩余次数 |
| `corrected_le()` | 当 `SW=6Cxx` 时返回实际长度 `xx` |

`CommandResponse::set(const ApduResponse&)` 用原始响应填充命令响应公共部分。

### TLV 工具

```cpp
struct Tlv { uint32_t tag; Bytes value; std::vector<Tlv> children; };
std::vector<Tlv> parse_tlv(const Bytes& data);
const Tlv* find_tlv(const std::vector<Tlv>& items, uint32_t tag);
std::optional<Bytes> find_tlv_value(const std::vector<Tlv>& items, uint32_t tag);
```

支持单字节及多字节 tag（如 `9F0C`）、短格式和长格式长度，以及构造型 TLV 的递归解析。

### 状态字描述

```cpp
std::string status_word_name(uint16_t sw);
std::string status_word_name(uint8_t sw1, uint8_t sw2);
```

`Sw` 枚举包含手册 6.2 节常见状态码（`9000`、`63Cx`、`6A82`、`9302`、`9401` 等）。

## 2. 加密（`crypto.hpp`）

全部为可移植的纯 C++ 实现，无外部加密库。

| 函数 | 说明 |
| --- | --- |
| `des_encrypt_block(key8, block8)` / `des_decrypt_block` | 标准单 DES 单块 |
| `cipher_encrypt_block(key, block8)` / `cipher_decrypt_block` | 按 FMCOS 密钥规则：8 字节=DES；16 字节=3DES EDE(K1,K2,K1)；24 字节=3DES EDE(K1,K2,K3) |
| `cipher_encrypt_ecb(key, data)` / `cipher_decrypt_ecb` | 多块 ECB，长度必须为 8 的倍数 |
| `pboc_pad(data)` / `pboc_unpad(data)` | 追加 `0x80` 后补零至 8 字节边界；`pboc_unpad` 去除填充，格式错误返回 `nullopt` |
| `pboc_mac(key, data, init = 8 个 0, out_len = 4)` | PBOC/FMCOS MAC（手册 11.3，CBC 方式，8 字节密钥用单 DES，16 字节用 3DES） |
| `command_mac(key, cla, ins, p1, p2, lc, data, challenge)` | CLA 低半字节为 4 的命令 MAC；输入为 `cla|ins|p1|p2|lc|data`，初值 `challenge[0..3]||00000000` |
| `pboc_encrypt_data(key, plaintext)` | 数据线路加密（11.4.1）：先加 1 字节 LD，仅在非 8 倍数时填 `80 00...`，ECB 加密 |
| `pboc_decrypt_data(key, ciphertext)` | 数据线路解密（11.4.2）：ECB 解密后按 LD 截取 |
| `transaction_mac(key, data)` | 交易 MAC/TAC：零初值 PBOC MAC，取左 4 字节 |
| `derive_key_block(key, seed8)` | 用单/3DES 对一个 8 字节种子做加密，得到过程密钥 |
| `derive_process_key_online(key, random4, online_seq)` | 种子 `random(4)||online_seq(2)||80 00`（圈存、圈提、修改透支） |
| `derive_process_key_offline(key, random4, offline_seq, terminal_txn_seq)` | 种子 `random(4)||offline_seq(2)||terminal_txn_seq 低 2 字节`（消费、取现） |
| `derive_grey_temp_key(grey_key, random4, seq, terminal_txn_seq)` | 灰锁临时密钥 |
| `derive_grey_process_key(temp_key, terminal_random4)` | 灰锁过程密钥（种子 `terminal_random(4)||80000000`） |
| `xor_key_halves(key)` | 16 字节密钥左右两半异或（TAC DTK、重装 PIN 密钥规则） |
| `reload_pin_mac(reload_key, new_pin)` | RELOAD PIN 的 MAC |

密钥必须为 8、16 或 24 字节，数据块必须为 8 字节，否则抛 `std::invalid_argument`。

## 3. 传输层（`transport.hpp`）

```cpp
using ApduTransport = std::function<Bytes(const Bytes&)>;  // 命令 APDU 入，响应 APDU 出
using TraceCallback = std::function<void(bool outgoing, const Bytes& apdu)>;

Bytes build_apdu(cla, ins, p1, p2, data = {}, le = std::nullopt);
Bytes build_apdu_lc(cla, ins, p1, p2, data);  // 空数据也保留 Lc=0
```

`Card` 负责 APDU 收发、trace 回调与响应解析：

```cpp
Card card(transport);                 // 或默认构造后 set_transport()
card.set_transport(transport);
card.set_trace(callback);             // outgoing=true 命令，false 响应
card.clear_trace();
ApduResponse r = card.transmit(raw_apdu);
ApduResponse r = card.send(cla, ins, p1, p2, data, le);
ApduResponse r = card.send_with_lc(cla, ins, p1, p2, data);
```

传输回调返回的原始响应为 `数据 || SW1 || SW2`；响应不足 2 字节会抛异常。

### 3.1 Mock（`mock.hpp`）

`MockCard` 是内存状态机模拟卡，用于单元测试和 CLI 演示：

```cpp
MockCard mock;
mock.install_demo();                    // 安装演示应用和密钥
Card card(mock.transport());
mock.handle(raw_apdu);                  // 直接发送命令
mock.wallet_balance(0x0001);            // 查询演示钱包余额
mock.set_random_seed(123);              // 固定伪随机数，便于复现测试
```

`install_demo()` 布局：

| 路径 | FID | 说明 |
| --- | --- | --- |
| MF | `3F00` | 名称 `1PAY.SYS.DDF01` |
| ADF | `3F01` | 名称 `A00000000386980701`，承载密钥 00..08 |
| 密钥文件 | `0010` | 位于 ADF 下 |
| 二进制文件 | `0015` | 32 字节，初始全 0 |
| 循环记录文件 | `0018` | 10 条 × 16 字节 |
| ED 钱包 | `0001` | 初始余额 10000 |
| EP 钱包 | `0002` | 初始余额 5000 |
| 子 DF | `3F02` | 名称 `SUBAPP.01` |
| 子 DF 二进制 | `0003` | 16 字节 |

演示密钥：

| Key ID | 密钥/内容 | 用途 |
| --- | --- | --- |
| 00 | `0102030405060708` | 外部认证 |
| 01 | `1111111111111111` | LOAD |
| 02 | `2222222222222222` | PURCHASE / CAPP / CASH |
| 03 | `3333333333333333` | UNLOAD |
| 04 | `4444444444444444` | UPDATE OVERDRAW |
| 05 | `5555555555555555` | GREY LOCK |
| 06 | `6666666666666666` | RELOAD PIN |
| 07 | `8888888888888888` | 线路保护 / MAC |
| 08 | PIN `123456`（BCD `12 34 56`） | 3 次尝试机会 |

Mock 对权限、EEPROM 写入失败、异常长度等仅做简化处理，主要用于验证协议流程和算法。

### 3.2 PN532 串口（`pn532.hpp`）

```cpp
Pn532 pn532;
Pn532::Options opt;
opt.device = "/dev/ttyUSB0";
opt.baud = 115200;
pn532.open(opt);
pn532.sam_configuration();              // SAM 普通模式
auto uids = pn532.list_passive_targets();
Card card(pn532.transport());
// 或者：
ApduTransport t = make_pn532_transport(opt);
```

实现 PN532 UART 帧、ACK、`InListPassiveTarget`、`InDataExchange`、释放目标等；串口参数
为 raw 8N1。`data_exchange(apdu)` 可单独调用。

### 3.3 PC/SC / CCID（`pcsc.hpp`）

运行期 `dlopen("libpcsclite.so.1")`，无需编译期 PC/SC 头文件和库：

```cpp
Pcsc pcsc;
auto readers = pcsc.readers();
pcsc.connect();                         // 默认第一个读卡器、共享模式
pcsc.connect("Reader Name", true);
Bytes resp = pcsc.transmit(cmd_apdu);
Card card(pcsc.transport());
```

`connect` 请求 T=0|T=1 协议，实际协议由卡决定；`transmit` 支持短 APDU（命令数据
`Le=256` 编码为 `00`）。在没有 `libpcsclite.so.1` 或读卡器的环境中会抛异常，不影响其他
后端和构建。PC/SC 状态码按 `SCARD_E_*` / `SCARD_W_*` 标准名称报告；ACR122U 使用
pcsc-lite/libccid 前需避免内核 `pn533_usb` 占用，并确保当前用户通过 pcscd 的 polkit
授权（详见 README）。

## 4. 命令 API（`commands.hpp`）

所有函数第一个参数为 `Card&`。带 `LineProtection` 参数的函数默认不启用安全报文；启用后
按手册第 11 章自动加密数据、计算命令 MAC（CLA 低半字节置 4）、拆分响应 MAC 并解密响应。
全部响应结构都继承 `CommandResponse`（`sw1/sw2/data/sw()/ok()/warning()`）。

```cpp
struct LineProtection {
    bool enabled = false;
    bool encrypt = false;       // 是否加密命令数据（依赖文件保护标志）
    Bytes key;                  // 线路保护密钥 8/16/24 字节
    Bytes challenge;            // 最近一次 GET CHALLENGE 的 4 字节响应
};
```

### 7.1 – 7.3 安全命令

| 函数 | APDU | 响应结构/字段 |
| --- | --- | --- |
| `external_authenticate(card, key_id, encrypted_random)` | `00 82 00 key_id 08 <8字节>` | `ExternalAuthenticateResponse` |
| `get_challenge(card, le = 0x04)` | `00 84 00 00 Le` | `GetChallengeResponse::random` |
| `internal_authenticate(card, mode, key_id, data)` | `00 88 mode key_id Lc data` | `InternalAuthenticateResponse::result`、`mode`、`key_id` |

`InternalAuthMode`：`Encrypt=00`、`Decrypt=01`、`Mac=02`。

### 7.4 SELECT

| 函数 | 说明 |
| --- | --- |
| `select(card, p1, data)` | 原始 P1；`p1=00` 按 FID，`p1=04` 按 DF 名称 |
| `select_file_id(card, fid)` | `00 A4 00 00 02 <FID>` |
| `select_by_name(card, name)` | 接受 `Bytes` 或 `std::string_view` 名称 |
| `select_mf(card)` | 等价于 `select_file_id(card, 0x3F00)` |

`SelectResponse` 字段：

- `fci`：完整 FCI 数据（当响应含 tag `6F` 时）
- `has_fci`：是否返回 FCI（用于区分 DF/EF）
- `df_name`：tag `84` 的 DF 名称（`Bytes`，可能为二进制 AID）
- `dir_sfi`：tag `A5` 内 `88` 的第一个字节（目录 SFI）
- `tlvs`：解析后的完整 FCI TLV 树

### 7.5 – 7.9 文件数据

| 函数 | 说明 |
| --- | --- |
| `read_binary(card, offset, le = 0, short_file_id = nullopt, lp = {})` | `00 B0 P1 P2 [Le]`；`le=0` 表示不显式给出 Le（卡按剩余长度/最大长度返回）；指定 `short_file_id` 时 `P1=0x80|SFI`、`P2=offset(0..255)`，否则 P1P2 为 15 位偏移 |
| `update_binary(card, offset, data, short_file_id = nullopt, lp = {}, use_alternate_ins = false)` | `00 D6`；`use_alternate_ins=true` 使用备用 INS `D0` |
| `read_record(card, p1, short_file_id = 0, mode = ByRecordNumber, le = 0, lp = {})` | `00 B2 P1 P2 [Le]`，`P2=(SFI<<3)|mode` |
| `update_record(card, p1, short_file_id, mode, data, lp = {}, use_alternate_ins = false)` | `00 DC`（备用 `D2`），`P2=(SFI<<3)|mode` |
| `append_record(card, data, short_file_id = 0, lp = {})` | `00 E2 00 P2`，`P2=(SFI<<3)|4` |

枚举：

- `RecordReadMode`：`ByTag=0x00`（P1 为记录 tag）、`ByRecordNumber=0x04`（P1 为记录号）
- `RecordSearchMode`：`First=0x00`、`Last=0x01`、`Next=0x02`、`Previous=0x03`、`RecordNumber=0x04`

响应字段：

- `ReadBinaryResponse`：`value`（去掉/解密响应 MAC 后的数据）、`mac`（安全报文响应 MAC）
- `ReadRecordResponse`：`record`、`mac`
- `UpdateBinaryResponse` / `UpdateRecordResponse` / `AppendRecordResponse`：仅公共字段

### 7.10 – 7.13 PIN、擦除、密钥、创建文件

| 函数 | APDU/说明 |
| --- | --- |
| `verify_pin(card, key_id, pin, lp = {})` | `00 20 00 key_id Lc pin`，PIN 1..8 字节 |
| `erase_df(card)` | `80 0E 00 00 00`（显式 `Lc=0`） |
| `write_key(card, add, p1_or_key_type, key_id, data, lp = {}, force_cla84 = false)` | `80 D4 P1 key_id data`；`add=true` 时 P1=01，否则 P1 为密钥类型；`force_cla84` 强制 CLA `84` |
| `add_key(card, key_id, record, lp = {})` | 用 `KeyRecord` 编码后以 P1=01 添加 |
| `update_key(card, key_id, record, lp = {})` | P1=`record.type & 0x3F` 修改 |
| `create_file(card, fid, control_info)` | `80 E0 FID_HI FID_LO control` |

`KeyRecord`（`encode_key_record` 生成 wire 数据）：

| 字段 | 默认值 | 说明 |
| --- | --- | --- |
| `type` | `0x39` | 密钥类型字节（可含 `0x40/0x80` 保护位） |
| `usage_rights` | `0xF0` | 使用权限 |
| `change_rights` | `0xFF` | 修改权限 |
| `next_state` | `0xFF` | 非 CASE1 密钥 byte3：外部认证成功后的安全状态（后续状态） |
| `error_counter` | `0x33` | 非 CASE1 密钥 byte4：高半字节为最大次数，低半字节为剩余次数 |
| `key_version` | `0x01` | CASE1 对称密钥 byte3：密钥版本号 |
| `algorithm_id` | `0x01` | CASE1 对称密钥 byte4：算法标识 |
| `key` | 空 | 密钥内容 |

CASE1 对称密钥类型（`30/31/32/34/35/3C/3D/3E/3F`，可通过
`is_version_algorithm_key_type()` 判断）的线上编码为
`type usage change key_version algorithm_id key`；其余类型（`39` 外部认证、
`3A` PIN、`37/36/38` 等）为 `type usage change next_state error_counter key`。

创建文件的便捷函数与 control info 构造：

| 函数 | 说明 |
| --- | --- |
| `make_df_control(space, create_perm, erase_perm, app_id, name, flags = 0, reserved = 0xFFFF)` | DF 控制信息，名称 5..16 字节 |
| `make_binary_control(space, read_perm, write_perm, flags = 0, reserved_last = 0xFF)` | 二进制文件 |
| `make_record_control(type, count, length, read_perm, write_perm, flags = 0, reserved_last = 0xFF)` | 定长/变长/循环记录文件 |
| `make_wallet_control(usage_perm, txn_record_sfi = 0x01)` | 钱包文件 |
| `make_key_file_control(space, df_short_id, add_perm)` | 密钥文件 |
| `create_df(card, fid, space, create_perm, erase_perm, app_file_id, name, flags = 0)` | DF |
| `create_binary_file(card, fid, space, read_perm, write_perm, flags = 0, reserved_last = 0xFF)` | 二进制 |
| `create_record_file(card, fid, type, count, length, read_perm, write_perm, flags = 0, reserved_last = 0xFF)` | 记录文件 |
| `create_wallet_file(card, fid, usage_perm, txn_record_sfi = 0x01)` | 钱包 |
| `create_key_file(card, fid, space, df_short_id, add_perm)` | 密钥文件 |

`FileType` 枚举：`DF=0x38`、`Binary=0x28`、`FixedRecord=0x2A`、`VariableRecord=0x2C`、
`CyclicRecord=0x2E`、`Wallet=0x2F`、`KeyFile=0x3F`。  
`FILE_FLAG_LINE_MAC=0x80`、`FILE_FLAG_LINE_ENCRYPT=0x40` 可与文件类型按位或。

### 8.1 – 8.6 卡片/应用/PIN 管理

| 函数 | APDU | 说明 |
| --- | --- | --- |
| `card_block(card, mac)` | `84 16 00 00 04 <MAC>` | 永久锁卡 |
| `card_block_auto(card, line_key, challenge)` | 自动计算 MAC | |
| `application_unblock(card, mac)` / `application_unblock_auto(...)` | `84 18 00 00 04 <MAC>` | 恢复当前应用 |
| `application_block(card, permanent, mac)` / `application_block_auto(...)` | `84 1E 00 P2 04 <MAC>`，`P2=00` 临时、`P2=01` 永久 | |
| `pin_unblock(card, key_id, encrypted_pin, mac)` | `84 24 key_id 00 Lc <enc_pin>||MAC4` | 加密 PIN 8 或 16 字节 |
| `pin_unblock_auto(card, key_id, new_pin, line_key, challenge)` | 自动加密 PIN 并算 MAC | 需先取得 challenge |
| `reload_pin(card, key_id, new_pin, mac)` | `80 5E 00 key_id Lc <new_pin>||MAC4`，PIN 2..6 字节 | |
| `reload_pin_auto(card, key_id, new_pin, reload_key)` | 自动用 `reload_pin_mac` | |
| `change_pin(card, key_id, old_pin, new_pin, lp = {}, force_cla84 = false)` | `80 5E 01 key_id Lc old_pin||FF||new_pin` | PIN 1..8 字节 |

对应响应类型均为空结构（只含公共 `CommandResponse`）。

### 8.7 – 8.14 PBOC 交易命令

初始化命令统一返回解析后的字段；`parsed` 表示响应数据长度足够且解析成功。

| 函数 | APDU | 响应结构及字段 |
| --- | --- | --- |
| `initialize_for_load(card, wallet, key_id, amount, terminal_id)` | `80 50 00 P2`，P2=01 ED / 02 EP | `InitializeForLoadResponse`: `old_balance`、`online_txn_seq`、`key_version`、`algorithm_id`、`random`、`mac1` |
| `credit_for_load(card, host_date, host_time, mac2)` | `80 52 00 00` | `CreditForLoadResponse::tac` |
| `initialize_for_purchase(card, wallet, key_id, amount, terminal_id)` | `80 50 01 P2` | `InitializeForPurchaseResponse`: `old_balance`、`offline_txn_seq`、`overdraft_limit`、`key_version`、`algorithm_id`、`random` |
| `debit_for_purchase(card, terminal_txn_seq, date, time, mac1)` | `80 54 01 00` | `DebitResponse`: `tac`、`mac2` |
| `initialize_for_capp_purchase(card, key_id, amount, terminal_id)` | `80 50 03 02` | `InitializeForPurchaseResponse` |
| `update_capp_data_cache(card, p1, short_file_id, mode, data, lp = {})` | `80 DC P1 P2`（可保护） | `UpdateCappDataCacheResponse` |
| `debit_for_capp_purchase(card, terminal_txn_seq, date, time, mac1)` | `80 54 01 00` | `DebitResponse` |
| `initialize_for_unload(card, key_id, amount, terminal_id, wallet = ED)` | `80 50 05 P2` | `InitializeForUnloadResponse`: `old_balance`、`online_txn_seq`、`key_version`、`algorithm_id`、`random`、`mac1` |
| `credit_for_unload(card, host_date, host_time, mac2)` | `80 54 03 00` | `CreditForUnloadResponse::mac3` |
| `initialize_for_cash_withdraw(card, key_id, amount, terminal_id)` | `80 50 02 01` | `InitializeForCashWithdrawResponse`（同消费初始化字段） |
| `debit_for_cash_withdraw(card, terminal_txn_seq, date, time, mac1)` | `80 54 01 00` | `DebitResponse` |
| `initialize_for_update(card, key_id, terminal_id)` | `80 50 04 01` | `InitializeForUpdateResponse`: `old_balance`、`online_txn_seq`、`old_overdraft_limit`、`key_version`、`algorithm_id`、`random`、`mac1` |
| `update_overdraw_limit(card, new_limit, date, time, mac2)` | `80 58 00 00` | `UpdateOverdrawLimitResponse::tac` |
| `get_transaction_prove(card, txn_type, txn_seq)` | `80 5A 00 txn_type` | `GetTransactionProveResponse::mac`、`tac` |
| `get_balance(card, wallet)` | `80 5C 00 P2` | `GetBalanceResponse`: `balance`、`balance_bytes`、`parsed` |

`WalletType`：`ED=0x01`、`EP=0x02`。日期为 4 字节压缩 BCD（`bcd_date`），时间为 3 字节
（`bcd_time`），终端编号为 6 字节，终端交易序号为 4 字节大端。

### 9.1 – 9.5 加油卡灰锁

| 函数 | APDU | 响应结构及字段 |
| --- | --- | --- |
| `initialize_for_grey_lock(card, wallet, key_id, terminal_id)` | `E0 7A 08 P2` | `InitializeForGreyLockResponse`: `old_balance`、`online_txn_seq`、`overdraft_limit`、`key_version`、`algorithm_id`、`random` |
| `grey_lock(card, terminal_txn_seq, terminal_random, date, time, mac1, le = 0x08)` | `E0 7C 08 00` | `GreyLockResponse`: `gtac`、`mac2` |
| `debit_for_unlock(card, wallet, amount, offline_txn_seq, terminal_id, terminal_txn_seq, date, time, gmac)` | `E0 7E 08 P2` | `DebitForUnlockResponse::tac` |
| `initialize_for_grey_unlock(card, wallet, key_id, terminal_id)` | `E0 7A 09 P2` | `InitializeForGreyUnlockResponse`: `balance`、`offline_txn_seq`、`online_txn_seq`、`key_version`、`algorithm_id`、`random`、`mac1` |
| `grey_unlock(card, amount, date, time, mac2, le = 0x08)` | `E0 7C 09 00` | `GreyUnlockResponse`: `gtac`、`mac2` |

### 表 1.1 中无详细章节的命令

| 函数 | APDU |
| --- | --- |
| `get_response(card, le)` | `00 C0 00 00 Le` |
| `unblock(card, p1, p2, data = {}, le = nullopt)` | `80 2C p1 p2 [Lc data] [Le]` |
| `pull(card, p1, p2, data = {}, le = nullopt)` | `80 30 p1 p2 ...` |
| `charge(card, p1, p2, data = {}, le = nullopt)` | `80 32 p1 p2 ...` |

后三个命令只做原始封装透传；`get_response` 返回 `GetResponseResponse`。

## 5. 高层 API（`highlevel.hpp`）

### 5.1 自动外部认证

```cpp
ExternalAuthResult r = external_authenticate_with_key(card, key_id, key, challenge_len = 4);
```

流程：`GET CHALLENGE` → 取随机数（默认 4 字节，右侧补零到 8 字节）→ 用 8/16/24 字节
密钥加密 → `EXTERNAL AUTHENTICATE`。`success()` 在两步都返回 `9000` 时为真。结果包含
`challenge`（含 `random`）、`encrypted_random`、`authenticate`。

### 5.2 交易 MAC/TAC 计算辅助

以下函数实现手册第 8 章公式，均为“PBOC MAC（零初值），取 4 字节”：

- 类型：`purchase_transaction_type(wallet)`（ED=05、EP=06），`load_transaction_type(wallet)`（ED=01、EP=02）
- 圈存：`calc_load_mac1(process_key, old_balance, amount, wallet, terminal_id)`；`calc_credit_for_load_mac2(process_key, amount, wallet, terminal_id, host_date, host_time)`
- 消费：`calc_purchase_mac1(process_key, amount, wallet, terminal_id, terminal_date, terminal_time)`
- 复合消费：`calc_capp_purchase_mac1(process_key, amount, terminal_id, terminal_date, terminal_time)`
- 取现：`calc_cash_withdraw_mac1(process_key, amount, terminal_id, terminal_date, terminal_time)`
- 借记公共 MAC2：`calc_debit_mac2(process_key, amount)`
- 圈提：`calc_unload_mac1(...)`、`calc_credit_for_unload_mac2(...)`、`calc_credit_for_unload_mac3(...)`
- 修改透支：`calc_update_overdraw_mac1(...)`、`calc_update_overdraw_mac2(...)`
- TAC：`calc_tac(dtk, data)`（DTK 左右 8 字节异或后做 PBOC MAC）
- 灰锁：`calc_grey_lock_mac1(...)`、`calc_debit_for_unlock_gmac(process_key, amount)`

### 5.3 交易流程封装

每个流程的结构体都包含完整请求、结果状态 `success`/`error`、各步命令响应与计算出的 MAC。

| 高层函数 | 请求结构 | 结果结构 |
| --- | --- | --- |
| `perform_load_transaction` | `LoadTransactionRequest`: `wallet`、`key_id`、`amount`、`terminal_id`、`host_date`、`host_time`、`key`、`verify_card_mac1`、可选 `pin_key_id`/`pin` | `LoadTransactionResult`: `init`、`process_key`、`calculated_mac1`、`mac1_verified`、`mac2`、`credit` |
| `perform_purchase_transaction` | `PurchaseTransactionRequest`: `wallet`、`key_id`、`amount`、`terminal_id`、`terminal_txn_seq`、`terminal_date`、`terminal_time`、`key`、`verify_card_mac2`、可选 `pin_key_id`/`pin` | `PurchaseTransactionResult`: `init`、`process_key`、`mac1`、`debit`、`calculated_mac2`、`mac2_verified` |
| `perform_capp_purchase_transaction` | `CappPurchaseTransactionRequest`: `key_id`、`amount`、`terminal_id`、`terminal_txn_seq`、`terminal_date`、`terminal_time`、`key`、`cache_updates`（`CappCacheUpdate{p1, short_file_id, mode, data, protection}`）、`verify_card_mac2`、可选 `pin_key_id`/`pin` | `CappPurchaseTransactionResult`: `init`、`process_key`、`mac1`、`cache_responses`、`debit`、`calculated_mac2`、`mac2_verified` |
| `perform_unload_transaction` | `UnloadTransactionRequest`: `wallet`、`key_id`、`amount`、`terminal_id`、`host_date`、`host_time`、`key`、`verify_card_mac1`、可选 `pin_key_id`/`pin` | `UnloadTransactionResult`: `init`、`process_key`、`calculated_mac1`、`mac1_verified`、`mac2`、`credit`（含 `mac3`）、`calculated_mac3`、`mac3_verified` |
| `perform_cash_withdraw_transaction` | `CashWithdrawTransactionRequest`: `key_id`、`amount`、`terminal_id`、`terminal_txn_seq`、`terminal_date`、`terminal_time`、`key`、`verify_card_mac2`、可选 `pin_key_id`/`pin` | `CashWithdrawTransactionResult`: `init`、`process_key`、`mac1`、`debit`、`calculated_mac2`、`mac2_verified` |
| `perform_update_overdraw_transaction` | `UpdateOverdrawTransactionRequest`: `key_id`、`new_overdraft_limit`、`terminal_id`、`host_date`、`host_time`、`key`、`verify_card_mac1`、可选 `pin_key_id`/`pin` | `UpdateOverdrawTransactionResult`: `init`、`process_key`、`calculated_mac1`、`mac1_verified`、`mac2`、`update` |
| `perform_grey_lock_transaction` | `GreyLockTransactionRequest`: `wallet`、`key_id`、`terminal_id`、`terminal_txn_seq`、`terminal_random`、`date`、`time`、`grey_key`、可选 `pin_key_id`/`pin` | `GreyLockTransactionResult`: `init`、`temp_key`、`process_key`、`mac1`、`lock`（含 `gtac`、`mac2`） |
| `perform_debit_for_unlock` | `(card, GreyLockTransactionResult&, wallet, DebitForUnlockRequest{amount, offline_txn_seq, terminal_id, terminal_txn_seq, date, time})` | `GreyUnlockDebitResult`: `gmac`、`debit` |
| `initialize_for_grey_unlock` + `grey_unlock` | 高层由调用者组合，也可直接使用低层命令 | 两个命令响应分别返回 |

流程中卡返回的 MAC 会用请求中的密钥/过程密钥重新计算校验；`verify_*` 设为 `false` 可跳过
校验。任何一步 SW 非 `9000` 时 `success=false` 并填写 `error` 描述。所有密钥长度、终端编号
和日期长度在发命令前会做检查，非法参数抛 `std::invalid_argument`。

若请求的 `pin` 非空，高层交易函数会先执行 `VERIFY PIN(pin_key_id, pin)`，再发送交易初始化
命令。真机 FMCOS 卡的部分交易/钱包可能要求先验证 PIN；未验证时可能返回 `6982`（不满足安全
状态）或 `6985`（使用条件不满足）。PIN 字节必须与发卡时写入的口令密钥完全一致（模板默认
`PIN_VALUE=123456` 写入 BCD `12 34 56`，对应 `--pin 00 123456`）。
此外，钱包文件必须在控制信息 BYTE7 中指定与交易明细文件匹配的 SFI，且应用下需存在对应
的循环记录文件；否则 `INITIALIZE FOR LOAD` 也可能返回 `6985`。

### 5.4 目录枚举扫描

FMCOS 没有目录列表命令，`scan_files_json` 通过枚举 SELECT FID 探测：

```cpp
struct DirectoryScanOptions {
    bool start_by_name = false;
    Bytes start_name;               // start_by_name=true 时使用
    uint16_t start_fid = 0x3F00;    // 3F00 表示 MF
    bool recursive = true;
    size_t max_depth = 3;
    std::vector<uint16_t> explicit_fids;  // 非空时替代范围枚举
    uint16_t fid_range_begin = 0x0000;
    uint16_t fid_range_end = 0xFFFF;
};

std::string scan_files_json(Card& card, const DirectoryScanOptions& options = {});
std::string scan_files_json(Card& card, uint16_t start_fid, bool recursive);
std::string scan_files_json(Card& card, const Bytes& start_name, bool recursive);
```

行为约定：

- 依次尝试候选 FID，`SELECT` 成功且返回 FCI（含 tag `6F`）视为 DF，否则视为 EF。
- 递归时进入 DF 继续扫描，完成后按路径恢复父目录；结束时会恢复起始目录（或切回起始 DF）。
- 结果包含扫描树和安全转义的 JSON 字符串；起始文件选择失败时返回 `{"ok": false, ...}` 并附带状态字。
- `explicit_fids` 为空时枚举 `[fid_range_begin, fid_range_end]`，范围很大时较慢，建议指定候选列表或较窄范围。

JSON 字段：

```json
{
  "ok": true,
  "recursive": true,
  "max_depth": 3,
  "candidate_fids": ["3F01", "3F02", "0015"],
  "scanned": 12,
  "found": 3,
  "tree": {
    "fid": "3F00",
    "type": "DF",
    "name_hex": "315041592e5359532e4444463031",
    "name": "1PAY.SYS.DDF01",
    "dir_sfi": 1,
    "fci": "6f15...",
    "children": [
      { "fid": "3F01", "type": "DF", "name_hex": "a00000000386980701", "fci": "6f10..." },
      { "fid": "0015", "type": "EF" }
    ]
  }
}
```

- `name_hex` 始终存在（DF 有名称时）；`name` 仅在全部字节可打印 ASCII 时出现
- `dir_sfi`、`fci`、`children` 存在时才输出
- 失败示例：`{"ok": false, "error": "select start file failed", "sw": "6A82", ...}`

辅助函数 `select_by_fid_path(card, path)` 从 MF 开始依次选择路径中的 FID，遇到第一个失败
即返回该响应。

## 6. CLI（`build/fmcos-cli`）

### 6.1 启动参数

| 选项 | 说明 |
| --- | --- |
| `-b, --backend <demo\|mock\|pn532\|pcsc>` | 传输后端，默认 `demo`（内置演示卡）；`mock` 为空白模拟卡 |
| `--pn532-device <dev>` | 使用 PN532 串口并指定设备（默认 `/dev/ttyUSB0`） |
| `--pcsc-reader <name>` | 使用 PC/SC 读卡器（默认第一个） |
| `--seed <n>` | 设置 mock/demo 随机数种子 |
| `--trace` | 启动时打开 APDU 收发打印（输出到 stderr） |
| `--no-hint` | 关闭提示信息 |
| `--no-readline` | 不加载 readline（无补全） |
| `-c, --command <line>` | 执行一条命令（可重复），执行后退出 |
| `-h, --help`, `--version` | 帮助/版本 |

交互式终端下通过 `dlopen("libreadline.so.8")` 动态加载 readline，支持命令和子关键字 Tab
补全；没有 readline 时自动降级为普通 `std::getline` 输入。标准输入非终端时按批处理逐行
执行。`-c/--command` 批处理模式遇到第一条失败命令时立即停止并返回非零退出码，便于脚本
使用。CLI 在未知命令、参数错误时给出最近命令建议和用法提示（`hint on/off` 可切换）。

### 6.2 交互命令

| 命令 | 用法/说明 |
| --- | --- |
| `help [command]` | 列出全部命令或查看某命令用法 |
| `exit` / `quit` | 退出 |
| `status` | 显示后端、trace、hint、readline、线路保护状态 |
| `trace [on\|off]` | 打开/关闭 APDU 交互打印 |
| `hint [on\|off]` | 打开/关闭提示 |
| `backend <mock\|demo\|pn532\|pcsc> [arg]` | 切换后端 |
| `keys` | 显示 demo 卡文件布局和密钥 |
| `apdu <respond-apdu-hex>` | 发送任意原始 APDU |
| `raw <cla> <ins> <p1> <p2> [data-hex] [le]` | 按字段构造并发送 APDU |
| `getchallenge [le]` | GET CHALLENGE 并保存随机数用于线路保护 |
| `external <key-id> <encrypted-8-byte-hex>` | EXTERNAL AUTHENTICATE |
| `auth <key-id> <key-hex> [challenge-len]` | 自动外部认证 |
| `internal <encrypt\|decrypt\|mac> <key-id> <data-hex>` | INTERNAL AUTHENTICATE |
| `select <fid <FID>\|name <ascii>\|namehex <hex>\|mf>` | 选择文件/DF |
| `read <offset> <length> [short-fid]` | READ BINARY（支持线路保护） |
| `write <offset> <data-hex> [short-fid]` | UPDATE BINARY |
| `readrecord <p1> [tag\|record] [le] [short-fid]` | READ RECORD |
| `updaterecord <p1> [short-fid] [first\|last\|next\|previous\|record] <data-hex>` | UPDATE RECORD |
| `appendrecord <data-hex> [short-fid]` | APPEND RECORD |
| `verifypin <key-id> <pin>` | VERIFY PIN；PIN 默认按十六进制/BCD 字节解析，支持 `hex:`、`bcd:`、`ascii:` 前缀 |
| `erase` | ERASE DF |
| `writekey <add\|update> <key-id> <key-type> <key-hex> [usage] [change] [next\|version] [errcnt\|algo]` | WRITE KEY；`30/31/32/34/35/3C-3F` 第 7/8 参数为密钥版本号/算法标识；`writekey raw <p1> <key-id> <data-hex>` 为原始数据 |
| `createdf <fid> <space> <name-or-hex:name> [...]` | CREATE FILE DF |
| `createbin <fid> <space> [read-perm] [write-perm] [flags]` | CREATE FILE 二进制 |
| `createrec <fid> <fixed\|var\|cyclic> <count> <length> [...]` | CREATE FILE 记录 |
| `createwallet <fid> [usage-perm] [txn-record-sfi]` | CREATE FILE 钱包 |
| `createkeyfile <fid> <space> <df-short-id> [add-perm]` | CREATE FILE 密钥文件 |
| `cardblock auto <line-key-hex>` | CARD BLOCK（自动取 challenge + MAC） |
| `appblock auto <line-key-hex> [permanent]` | APPLICATION BLOCK |
| `appunblock auto <line-key-hex>` | APPLICATION UNBLOCK |
| `pinunblock auto <key-id> <new-pin> <line-key-hex>` | PIN UNBLOCK（自动加密 + MAC） |
| `reloadpin <key-id> <new-pin> <reload-key-hex>` | RELOAD PIN（自动 MAC） |
| `changepin <key-id> <old-pin> <new-pin>` | CHANGE PIN |
| `load <ed\|ep> <key-id> <key-hex> <amount> <terminal-hex> [host-date\|-] [host-time\|-] [--pin <pin-key-id> <pin>]` | 圈存完整流程 |
| `purchase <ed\|ep> ... <txn-seq> [date\|-] [time\|-] [--pin <pin-key-id> <pin>]` | 消费完整流程 |
| `capp <key-id> <key-hex> <amount> <terminal-hex> <txn-seq> [date\|-] [time\|-] [p1:sfi:data-hex ...] [--pin <pin-key-id> <pin>]` | 复合消费流程；缓存更新可用 `r:p1:sfi:data` 表示按记录号 |
| `unload <ed\|ep> ... [--pin <pin-key-id> <pin>]` | 圈提完整流程 |
| `cash <key-id> ... <txn-seq> [date\|-] [time\|-] [--pin <pin-key-id> <pin>]` | 取现完整流程 |
| `updoverdraw <key-id> <key-hex> <new-limit> <terminal-hex> [date\|-] [time\|-] [--pin <pin-key-id> <pin>]` | 修改透支限额 |
| `greylock <ed\|ep> <key-id> <grey-key> <terminal-hex> <txn-seq> <random4> [date\|-] [time\|-] [--pin <pin-key-id> <pin>]` | 灰锁流程并保存过程密钥 |
| `debitunlock <amount> <offline-seq> <terminal-hex> <txn-seq> [date] [time]` | 解扣（使用上次 `greylock` 的过程密钥） |
| `greyunlock <ed\|ep> <key-id> <terminal-hex> <amount> <mac2> [date] [time]` | 灰锁解扣初始化 + GREY UNLOCK |
| `balance [ed\|ep]` | GET BALANCE 并解析金额 |
| `getprove <txn-type> <txn-seq>` | GET TRANSACTION PROVE |
| `initload` / `creditload` / `initpurchase` / `debit` / `initcapp` / `initunload` / `creditunload` / `initcash` / `initupdate` / `updateoverdraw` / `initgrey` / `initgreyunlock` | 低层交易命令，供脚本分步调试；`initload` 等初始化命令支持 `--pin <pin-key-id> <pin>` |
| `getresponse <le>` | GET RESPONSE |
| `unblock` / `pull` / `charge <p1> <p2> [data-hex] [le]` | 原始命令封装 |
| `scan [--start-fid FID \| --start-name ASCII \| --start-name-hex HEX] [--recursive\|--no-recursive] [--depth N] [--fids A,B,...] [--fid-range BEGIN-END]` | 枚举扫描并输出 JSON |
| `lp <on\|off\|status\|key <key-hex>>`, `lpenc <on\|off>`, `lpkey <key-hex>` | 线路保护配置 |

CLI 数值约定：FID、CLA/INS/P1/P2、密钥 ID、密钥类型和权限字节按十六进制解析（允许 `0x`
前缀）；金额、偏移、长度、交易序号等按十进制解析（交易序号可用 `0x` 前缀）。日期可用
`YYYY-MM-DD` 或 8 位十六进制 BCD `YYYYMMDD`，时间可用 `HH:MM:SS` 或 6 位十六进制
`HHMMSS`，`-` 或 `now` 表示当前时间。PIN 默认按十六进制字节解析（如 `123456` 表示
BCD 字节 `12 34 56`，与发卡模板一致）；也可使用 `hex:`、`bcd:`（十进制数字自动补 `F`）、
`ascii:`/`str:` 前缀显式指定编码。

### 6.3 示例

```bash
# 启动演示卡并执行若干命令
./build/fmcos-cli --backend demo \
  -c 'select namehex A00000000386980701' \
  -c 'auth 0 0102030405060708' \
  -c 'balance ed' \
  -c 'load ed 01 1111111111111111 500 010203040506 --pin 08 123456' \
  -c 'balance ed' \
  -c 'scan --start-fid 3F00 --recursive --fids 3F01,3F02,0015,0001'

# 打印 APDU 交互
./build/fmcos-cli --backend demo --trace -c 'auth 0 0102030405060708'
```

## 7. 手册约定与实现差异

- **GREY LOCK 报文长度**：手册表格中 Lc=0B 与字段总长度（4+4+4+3+4=19 字节）矛盾，实现按
  字段实际长度发送。`GREY LOCK` / `GREY UNLOCK` 默认 `Le=8`（返回 GTAC+MAC2）。
- **WRITE KEY**：P1=01 表示添加；修改时 P1 为密钥类型（清除保护位 `& 0x3F`）。`force_cla84`
  允许强制 CLA 为 `84`（部分命令手册示例使用 `84`）。
- **UPDATE BINARY / UPDATE RECORD**：默认 INS 使用 `D6` / `DC`；通过 `use_alternate_ins=true`
  可使用表 1.1 中的备用 INS `D0` / `D2`。
- **ERASE DF**：命令编码要求空数据但存在 `Lc=00`，因此使用 `build_apdu_lc` 显式保留该字节。
- **安全报文**：命令数据先按需加密（`pboc_encrypt_data`），再以 `command_mac` 计算 4 字节
  MAC 附加在数据末尾，CLA 低半字节置 4，Lc 包含 MAC。响应按相同线路密钥拆分 MAC 并解密。
- **表 1.1 附加命令**：`UNBLOCK`、`PULL`、`CHARGE` 手册未给详细章节，只封装原始数据透传；
  `GET RESPONSE` 提供 Le 参数封装。
- **目录扫描识别规则**：FMCOS 无目录列表命令，因此以 `SELECT` 成功且返回 FCI（`6F`）识别
  DF，以 `SELECT` 成功但无 FCI 识别 EF；若卡片对 EF 也返回 FCI，需要按实际卡片调整候选列表
  或调用方自行解析结果。

## 8. 测试

`ctest --test-dir build --output-on-failure` 运行 `tests/test_main.cpp`，包含：

- DES/3DES 标准向量、手册外部认证与内部认证 MAC 向量、PBOC padding/MAC/数据加解密、过程密钥
- 十六进制/大端/BCD/APDU 响应、TLV 解析、状态码
- `Card` 回调与 trace
- Mock 卡：选择、认证、文件/记录读写、PIN、密钥添加/修改、应用/卡片锁定、线路保护
- 高层交易：LOAD（ED/EP）、PURCHASE（ED/EP）、CAPP、CASH WITHDRAW、UNLOAD、
  UPDATE OVERDRAW、GREY LOCK + DEBIT FOR UNLOCK、GREY UNLOCK 初始化与命令
- 目录扫描 JSON（递归、非递归、按名称起点、错误返回、路径恢复）

测试不连接真实读卡器。

## 9. PAM 登录卡模块（`pam/`）

`pam/` 目录提供基于 `INTERNAL AUTHENTICATE` 的刷卡登录实现，详见
[pam/README.md](../pam/README.md)。主要接口（`pam/login_card.hpp`，命名空间
`fmcos_login`）：

| 接口 | 说明 |
| --- | --- |
| `LoginCardConfig` | 登录密钥配置：`key_id`、`key_type`、权限、目标 `aid`/`fid`、`key`（8/16/24 字节） |
| `TransportOptions` | 读卡器后端配置（`pcsc`/`pn532`、reader、device） |
| `serialize_key_file` / `parse_key_file` | `<home>/.fmcos-login/key` 文本格式序列化/解析 |
| `load_key_file` / `save_key_file_secure` / `remove_key_file_secure` | 密钥文件安全读写（root 所有、权限检查、拒绝符号链接、原子写入） |
| `select_login_application` | 选择 MF 后按 `aid` 或 `fid` 选择登录应用 |
| `verify_login_challenge` / `verify_login_card` | 给定或自动生成 8 字节随机挑战，执行内部认证并与本地密钥复算结果比对 |
| `with_card_transport` | 按 `TransportOptions` 打开 PC/SC 或 PN532 并执行回调 |

构建产物：

- `build/pam_fmcos.so`：PAM 认证模块，检查目标用户家目录密钥文件的安全属性，
  验证成功返回 `PAM_SUCCESS`，失败记录 `pam_syslog` 并返回 `PAM_AUTH_ERR`。
- `build/fmcos-login-card`：管理工具，支持 `provision`（写卡并保存密钥）、
  `verify`、`show`、`remove`、`list`。

`ctest --test-dir build --output-on-failure -R fmcos-pam-tests` 运行 `pam/tests/test_login_card.cpp`，测试密钥文件格式与安全属性、
Mock 卡上的内部认证挑战应答（正确/错误密钥、错误 key id、错误应用、FID 回退）以及随机数
生成。管理工具的写卡/删除操作需要 root 和真实卡片，自动测试不覆盖硬件路径。

## 10. 消费卡发卡模板

`docs/issue_purchase_card.template.sh` 是基于 `fmcos-cli` 的发卡模板，默认参数遵循手册
附录 A：

- `3F01` ADF 名称 `A00000000386980701`
- 密钥文件 `0010`：主控外部认证 `00`（39）、圈存 `01`（3F）、消费 `02`（3E）、
  圈提 `03`（3D）、修改透支 `04`（3C）、内部/TAC `05`（34）、线路保护 `00`（36）、
  重装 PIN `07`（38）、PIN `00`（3A）、内部认证登录 `09`（30）、灰锁 `0A`（35）
  （`39/00`、`36/00`、`3A/00` 按类型+标识区分）
- 二进制文件 `0015`（30 字节，`A8` 线路保护）与 `0016`（39 字节，`A8` 线路保护）
- 循环记录文件 `0018`（10×23 字节，SFI `18`，读权限 `F1`，写权限 `EF`）
- ED 钱包 `0001`、EP 钱包 `0002`（交易明细 SFI `18`）

模板中的 PIN 以十进制数字配置并按 BCD 写入（默认 `123456` → `12 34 56`）；
写 `0015`/`0016` 时先选择目标 EF 并启用
`KEY_LINE` 线路保护。所有参数均可通过同名环境变量覆盖，`DRY_RUN=1` 仅打印 `fmcos-cli`
命令，`TRACE=1` 打印 APDU 交互，`RUN_SMOKE_TEST=1`（默认）在最后校验 PIN 并查询钱包
余额。模板中的默认密钥/数据仅作示例，真实发卡前必须替换。`mock`/`demo` 后端每次 CLI
进程都会重置，不能跨脚本步骤保持状态，因此完整发卡仅支持 `pcsc`/`pn532` 读卡器。
