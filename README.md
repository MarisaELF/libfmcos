# libfmcos

FMCOS 2.0 卡片操作库与命令行工具（C++17 / gcc）。

- 完整封装手册第 7、8、9 章命令及表 1.1 附加命令（测试命令除外），每条命令返回分字段结构体
- 自带可移植 DES / 3DES、PBOC padding/MAC、线路加密与过程密钥推导，无加密库依赖
- 传输层通过回调 `std::function<Bytes(const Bytes&)>` 注入，预设后端：
  - `MockCard`：内存模拟卡（含演示应用、ED/EP 钱包、PIN、密钥、灰锁等）
  - `Pn532`：PN532 UART 串口
  - `Pcsc`：运行期 `dlopen` 的 PC/SC / CCID
- 高层函数：给定密钥自动外部认证、LOAD / PURCHASE / CAPP / CASH / UNLOAD /
  UPDATE OVERDRAW / GREY 交易流程、目录枚举扫描输出 JSON
- CLI 支持 Tab 补全、错误提示与用法提示、APDU 收发 trace、批处理模式

详细接口说明见 [docs/API.md](docs/API.md)。

## 构建

```bash
make            # 生成 build/libfmcos.a 和 build/fmcos-cli
make test       # 构建并运行单元测试（全部基于 MockCard）
make clean
```

仅需要 g++（C++17）和标准 C 库；构建和链接参数由 Makefile 管理，PN532/PCSC 与 readline
均无需额外开发库。

## 快速使用

### 作为库链接

```cpp
#include "fmcos/commands.hpp"
#include "fmcos/highlevel.hpp"
#include "fmcos/mock.hpp"

using namespace fmcos;

MockCard mock;
mock.install_demo();
Card card(mock.transport());

auto auth = external_authenticate_with_key(card, 0x00, from_hex("0102030405060708"));
if (!auth.success()) return 1;

LoadTransactionRequest req;
req.wallet = WalletType::ED;
req.key_id = 0x01;
req.amount = 500;
req.terminal_id = from_hex("010203040506");
req.host_date = bcd_date(2026, 12, 28);
req.host_time = bcd_time(12, 34, 56);
req.key = from_hex("1111111111111111");
auto result = perform_load_transaction(card, req);
```

集成时将 `include/` 加入头文件搜索路径并链接 `build/libfmcos.a` 即可，具体编译和链接参数以
Makefile 为准。

自定义传输只需注册回调：

```cpp
ApduTransport transport = [](const Bytes& command_apdu) -> Bytes {
    // 发送 command_apdu 给读卡器并返回 数据 || SW1 || SW2
};
Card card(transport);
card.set_trace([](bool outgoing, const Bytes& apdu) {
    // outgoing=true 为命令 APDU，false 为响应 APDU
});
```

### CLI

```bash
# 交互模式（默认 demo 后端，支持 Tab 补全）
./build/fmcos-cli

# 指定后端
./build/fmcos-cli --backend demo
./build/fmcos-cli --backend mock
./build/fmcos-cli --backend pn532 --pn532-device /dev/ttyUSB0
./build/fmcos-cli --backend pcsc

# 打开 APDU 交互打印
./build/fmcos-cli --backend demo --trace

# 批处理模式：多条 -c 依次执行后退出
./build/fmcos-cli --backend demo \
  -c 'select namehex A00000000386980701' \
  -c 'auth 0 0102030405060708' \
  -c 'verifypin 8 123456' \
  -c 'balance ed' \
  -c 'scan --start-fid 3F00 --recursive --fids 3F01,3F02,0015,0001'

# 标准输入非终端时逐行执行
printf 'status\nbalance ed\nexit\n' | ./build/fmcos-cli --backend demo
```

进入 CLI 后可输入 `help` 查看全部命令，`help <命令>` 查看具体用法，`keys` 查看 demo 卡
文件布局和默认密钥，`status` 查看当前状态。选项：

- `-b, --backend <demo|mock|pn532|pcsc>`
- `--pn532-device <device>`、`--pcsc-reader <reader>`
- `--trace`、`--no-hint`、`--no-readline`、`--seed <n>`
- `-c, --command <line>`（可重复）
- `-h, --help`、`--version`

### PC/SC / ACR122U 排查

`Pcsc` 后端通过 `dlopen("libpcsclite.so.1")` 调用本机 pcsc-lite，需要：

- `pcscd` 服务可用，且 `libpcsclite.so.1` 与 `libccid` 已安装。
- 读卡器没有被内核 NFC 驱动占用。ACR122U 常被 `pn533_usb` 绑定，可先解绑并屏蔽该驱动：

  ```bash
  echo '2-4.3:1.0' | sudo tee /sys/bus/usb/drivers/pn533_usb/unbind
  printf 'blacklist pn533_usb\nblacklist pn533\n' | sudo tee /etc/modprobe.d/blacklist-acr122-pn533.conf
  ```

- pcscd 启用了 polkit 时，普通用户需要被允许执行
  `org.debian.pcsc-lite.access_pcsc` 和 `org.debian.pcsc-lite.access_card`；否则
  `SCardEstablishContext` 会失败并返回 `SCARD_W_SECURITY_VIOLATION`。可在
  `/etc/polkit-1/rules.d/` 中放行本机用户或 `wheel` 组，例如：

  ```javascript
  polkit.addRule(function(action, subject) {
      if ((action.id == "org.debian.pcsc-lite.access_pcsc" ||
           action.id == "org.debian.pcsc-lite.access_card") &&
          subject.isInGroup("wheel")) {
          return polkit.Result.YES;
      }
  });
  ```

连接后可先用 `apdu` 或 `scan --fids ...` 验证收发：

```bash
printf 'apdu 00A40000023F00\nquit\n' | ./build/fmcos-cli --backend pcsc --trace
```

## 演示卡（demo）摘要

| FID | 类型 | 说明 |
| --- | --- | --- |
| `3F00` | MF | `1PAY.SYS.DDF01` |
| `3F01` | ADF | `A00000000386980701` |
| `0010` | 密钥文件 | |
| `0015` | 二进制 | 32 字节 |
| `0018` | 循环记录 | 10 × 16 字节 |
| `0001` | ED 钱包 | 初始 10000 |
| `0002` | EP 钱包 | 初始 5000 |
| `3F02` | 子 DF | `SUBAPP.01` |
| `0003` | 二进制 | 位于 `3F02` 下 |

默认密钥（key id 为十六进制）：

```
00 0102030405060708  外部认证
01 1111111111111111  LOAD
02 2222222222222222  PURCHASE / CAPP / CASH
03 3333333333333333  UNLOAD
04 4444444444444444  UPDATE OVERDRAW
05 5555555555555555  GREY LOCK
06 6666666666666666  RELOAD PIN
07 8888888888888888  线路保护 / MAC
08 PIN 123456
```

## 测试

```bash
make test
```

当前环境未连接读卡器，测试全部通过 `MockCard` 验证协议、加解密算法、交易流程和扫描 JSON；
PN532/PC/SC 后端为编译通过的状态，未在真实硬件上验证。

## 手册差异说明

实现中的取舍和手册矛盾处理（例如 GREY LOCK 的 Lc 字段、备用 INS `D0/D2`、表 1.1 中无
详细章节的 `UNBLOCK/PULL/CHARGE`）见 [docs/API.md](docs/API.md) 第 7 节。
