#!/usr/bin/env bash
# ============================================================================
# FMCOS / PBOC 消费卡发卡模板脚本
#
# 适用对象：带 FMCOS 2.0 命令集的空白/待个人化卡片（MF 已存在，3F01 等应用
# 尚未建立，或目标 ADF FID/名称未被占用）。脚本按手册第 7 章建立：
#   - ADF（默认 3F01，名称 A00000000386980701）
#   - 密钥文件 0010 以及外部认证/PIN/圈存/消费/圈提/修改透支/内部认证/线路保护密钥
#   - 公共应用数据 0015、持卡人数据 0016（附录 A）
#   - 交易明细循环记录文件 0018（10 条 × 23 字节，SFI=18）
#   - ED 钱包 0001、EP 钱包 0002（交易记录 SFI=18）
#   - 内部认证登录密钥 09（类型 30，供 pam_fmcos / fmcos-login-card 刷卡登录）
#
# 使用前请复制为私有脚本并替换全部密钥/PIN/数据：
#   cp docs/issue_purchase_card.template.sh issue_purchase_card.sh
#   chmod +x issue_purchase_card.sh
#   ./issue_purchase_card.sh
#
# 支持环境变量覆盖任意参数，例如：
#   BACKEND=pcsc PCSC_READER="ACS ACR122U PICC Interface 00 00" \
#   KEY_ADMIN=... TRACE=1 ./issue_purchase_card.sh
#
# 注意：
#   - 脚本会真实写卡；请确认目标是待发卡，不要对已有余额/应用的卡运行。
#   - 默认密钥仅为模板示例，生产环境必须替换。
#   - FMCOS 每个目录只能有一个密钥文件（0010），且另一个 DF 下不能重复占用 FID。
#   - 若卡已有 3F01，请修改 ADF_FID/ADF_NAME_HEX 或先用工具擦除/换卡。
# ============================================================================
set -euo pipefail

# ------------------------------ 基本配置 ------------------------------------
CLI="${CLI:-./build/fmcos-cli}"
BACKEND="${BACKEND:-pcsc}"                  # pcsc / pn532
PCSC_READER="${PCSC_READER:-}"              # 空表示第一个 PC/SC 读卡器
PN532_DEVICE="${PN532_DEVICE:-/dev/ttyUSB0}"
TRACE="${TRACE:-0}"                         # 1: 打印 APDU 交互
DRY_RUN="${DRY_RUN:-0}"                     # 1: 只打印命令，不访问卡片（可配合任意 BACKEND）
RUN_SMOKE_TEST="${RUN_SMOKE_TEST:-1}"       # 1: 最后校验 PIN 并查询 ED/EP 余额
# 注意：mock/demo 后端每次 CLI 进程都会重置，无法跨步骤保持发卡状态，
# 因此完整发卡只支持真实读卡器（pcsc/pn532）；命令预览请设置 DRY_RUN=1。

# 应用与文件布局
ADF_FID="${ADF_FID:-3F01}"                  # 2 字节十六进制
ADF_NAME_HEX="${ADF_NAME_HEX:-A00000000386980701}"
ADF_SPACE="${ADF_SPACE:-2000}"              # 十进制，目录空间
ADF_CREATE_PERM="${ADF_CREATE_PERM:-FA}"    # 建立文件权限：安全状态 A..F
ADF_ERASE_PERM="${ADF_ERASE_PERM:-FA}"      # 擦除权限：安全状态 A..F
ADF_APP_FILE_ID="${ADF_APP_FILE_ID:-00}"    # 应用文件 ID 字节
KEY_FILE_SPACE="${KEY_FILE_SPACE:-512}"     # 十进制，密钥文件空间
KEY_FILE_DF_SFI="${KEY_FILE_DF_SFI:-81}"    # ADF 短标识符（高三位 100）
KEY_FILE_ADD_PERM="${KEY_FILE_ADD_PERM:-FA}" # 增加密钥权限：安全状态 A..F
ED_WALLET_FID="${ED_WALLET_FID:-0001}"
EP_WALLET_FID="${EP_WALLET_FID:-0002}"
TXN_RECORD_FID="${TXN_RECORD_FID:-0018}"
TXN_RECORD_SFI="${TXN_RECORD_SFI:-18}"      # 钱包控制信息 BYTE7
TXN_RECORD_COUNT="${TXN_RECORD_COUNT:-10}"  # 十进制
TXN_RECORD_LEN="${TXN_RECORD_LEN:-23}"      # 十进制
WALLET_USAGE_PERM="${WALLET_USAGE_PERM:-00}"

# ------------------------------ 密钥（请替换！）------------------------------
# 注意：CLI 中密钥/权限/密钥 ID 均为十六进制；长度 8/16/24 字节。
KEY_ADMIN="${KEY_ADMIN:-0011223344556677}"             # 00 外部认证/主控 39
KEY_LOAD="${KEY_LOAD:-1111111111111111}"               # 01 圈存 3F
KEY_PURCHASE="${KEY_PURCHASE:-2222222222222222}"       # 02 消费 3E
KEY_UNLOAD="${KEY_UNLOAD:-3333333333333333}"           # 03 圈提 3D
KEY_OVERDRAW="${KEY_OVERDRAW:-4444444444444444}"       # 04 修改透支 3C
KEY_INTERNAL="${KEY_INTERNAL:-55555555555555556666666666666666}" # 05 内部/TAC 34，16 字节
KEY_GREY="${KEY_GREY:-7777777777777777}"               # 0A 灰锁 35（可选）
KEY_LINE="${KEY_LINE:-8888888888888888}"               # 00 线路保护 36（文件控制信息保留字默认使用密钥标识 00）
KEY_RELOAD="${KEY_RELOAD:-9999999999999999}"           # 07 重装 PIN 38
PIN_VALUE="${PIN_VALUE:-123456}"                       # 00 PIN，3..12 位十进制数字（按 BCD 写入，2..6 字节）
LOGIN_KEY="${LOGIN_KEY:-A1A2A3A4A5A6A7A8}"             # 09 内部认证登录密钥 30

# 附录 A 数据文件内容；留空则跳过写入。0015=30 字节(60 hex)，0016=39 字节(78 hex)
# 0015: 发卡方标识(8) 应用类型(1) 应用版本(1) 应用序列号(10) 启用日期(4) 失效日期(4) 自定义(2)
APP_DATA_0015="${APP_DATA_0015:-000000000000000001010000000000000000000020260101203112310000}"
# 0016: 卡类型(1) 职工标识(1) 姓名(20) 证件号码(16) 证件类型(1)
CARDHOLDER_DATA_0016="${CARDHOLDER_DATA_0016:-010000000000000000000000000000000000000000000000000000000000000000000000000000}"

# ------------------------------ 辅助函数 ------------------------------------
CLI_ARGS=()
case "$BACKEND" in
  pcsc)
    CLI_ARGS+=(-b pcsc)
    if [[ -n "$PCSC_READER" ]]; then CLI_ARGS+=(--pcsc-reader "$PCSC_READER"); fi
    ;;
  pn532)
    CLI_ARGS+=(-b pn532 --pn532-device "$PN532_DEVICE")
    ;;
  mock|demo)
    if [[ "$DRY_RUN" != "1" ]]; then
      echo "BACKEND=$BACKEND 每次 CLI 进程都会重置，无法完成发卡；仅可在 DRY_RUN=1 时预览" >&2
      exit 2
    fi
    CLI_ARGS+=(-b "$BACKEND")
    ;;
  *)
    echo "不支持的 BACKEND: $BACKEND（完整发卡仅支持 pcsc/pn532；预览请用 DRY_RUN=1）" >&2
    exit 2
    ;;
esac
if [[ "$TRACE" == "1" ]]; then CLI_ARGS+=(--trace); fi

if [[ "$DRY_RUN" != "1" && ! -x "$CLI" ]]; then
  echo "找不到可执行文件: $CLI（请先执行 cmake 构建）" >&2
  exit 2
fi

hex_len() {
  local s="${1//[[:space:]:_-]/}"
  echo $(( ${#s} / 2 ))
}

require_hex_len() {
  local name="$1" value="$2" want="$3"
  if [[ -n "$value" ]]; then
    local got
    got="$(hex_len "$value")"
    if (( got != want )); then
      echo "$name 长度错误：需要 $want 字节，实际 $got 字节 ($value)" >&2
      exit 2
    fi
  fi
}

if [[ -n "$APP_DATA_0015" ]]; then require_hex_len "APP_DATA_0015" "$APP_DATA_0015" 30; fi
if [[ -n "$CARDHOLDER_DATA_0016" ]]; then require_hex_len "CARDHOLDER_DATA_0016" "$CARDHOLDER_DATA_0016" 39; fi

for key_var in KEY_ADMIN KEY_LOAD KEY_PURCHASE KEY_UNLOAD KEY_OVERDRAW \
               KEY_INTERNAL KEY_GREY KEY_LINE KEY_RELOAD LOGIN_KEY; do
  key_val="${!key_var}"
  key_len="$(hex_len "$key_val")"
  if [[ "$key_len" != "8" && "$key_len" != "16" && "$key_len" != "24" ]]; then
    echo "$key_var 长度错误：需要 8/16/24 字节，实际 $key_len 字节" >&2
    exit 2
  fi
done
# PIN_VALUE 按十进制数字输入，写卡时压缩为 BCD 字节（奇数位末尾补 F）。
pin_to_hex() {
  local pin="$1"
  if [[ ! "$pin" =~ ^[0-9]+$ ]]; then
    echo "PIN_VALUE 只能包含十进制数字: $pin" >&2
    exit 2
  fi
  if (( ${#pin} % 2 == 1 )); then pin="${pin}F"; fi
  printf '%s' "$pin"
}
PIN_HEX="$(pin_to_hex "$PIN_VALUE")"
if (( ${#PIN_HEX} < 4 || ${#PIN_HEX} > 12 )); then
  echo "PIN_VALUE 长度错误：压缩后需要 2..6 字节口令（3..12 位数字，奇数位补 F）" >&2
  exit 2
fi

run_cli() {
  local desc="$1"
  shift
  echo "==> $desc"
  local args=("$CLI" "${CLI_ARGS[@]}")
  local cmd
  for cmd in "$@"; do
    args+=(-c "$cmd")
  done
  if [[ "$DRY_RUN" == "1" ]]; then
    printf '   '
    printf '%q ' "${args[@]}"
    printf '\n'
    return 0
  fi
  if ! "${args[@]}"; then
    echo "!! 步骤失败: $desc" >&2
    exit 1
  fi
}

select_and_auth() {
  # 输出用于 -c 的参数：选择 MF -> 按名称选择 ADF -> 用密钥 00 外部认证
  printf '%s\n' \
    "select mf" \
    "select namehex $ADF_NAME_HEX" \
    "auth 00 $KEY_ADMIN"
}

write_key_after_admin() {
  local id="$1" type="$2" key="$3" usage="$4" change="$5" p1="$6" p2="$7"
  local cmds=()
  #while IFS= read -r line; do cmds+=("$line"); done < <(select_and_auth)
  cmds+=("writekey add $id $type $key $usage $change $p1 $p2")
  run_cli "写入密钥 $id（类型 $type）" "${cmds[@]}"
}

create_after_admin() {
  local desc="$1"; shift
  local cmds=()
  #while IFS= read -r line; do cmds+=("$line"); done < <(select_and_auth)
  cmds+=("$@")
  run_cli "$desc" "${cmds[@]}"
}

write_protected_binary() {
  local fid="$1" data="$2" desc="$3"
  if [[ -z "$data" ]]; then
    echo "==> 跳过 $desc（内容留空）"
    return 0
  fi
  local cmds=()
  #while IFS= read -r line; do cmds+=("$line"); done < <(select_and_auth)
  cmds+=(
    "select fid $fid"
    "lp key $KEY_LINE"
    "lp on"
    "getchallenge 4"
    "write 0 $data"
    "lp off"
  )
  run_cli "$desc" "${cmds[@]}"
}

# ------------------------------ 1. 建立 ADF ---------------------------------
run_cli "在 MF 下建立 ADF $ADF_FID ($ADF_NAME_HEX)" \
  "select mf" \
  "createdf $ADF_FID $ADF_SPACE hex:$ADF_NAME_HEX $ADF_CREATE_PERM $ADF_ERASE_PERM $ADF_APP_FILE_ID 00"

# ------------------------------ 2. 密钥文件与主控密钥 -----------------------
# FMCOS 规定密钥文件必须在目录中最先建立；本次进入目录时目录仍为空，
# 建立密钥文件后立即写入主控外部认证密钥 00。
run_cli "建立密钥文件 0010 并写入主控外部认证密钥 00" \
  "select mf" \
  "select namehex $ADF_NAME_HEX" \
  "createkeyfile 0010 $KEY_FILE_SPACE $KEY_FILE_DF_SFI $KEY_FILE_ADD_PERM" \
  "writekey add 00 39 $KEY_ADMIN F0 FA AA 88" \
  "select namehex $ADF_NAME_HEX" \
  "auth 00 $KEY_ADMIN"

# ------------------------------ 3. 其余密钥 ---------------------------------
# 非 CASE1 密钥参数: usage change next_state error_counter
# CASE1 密钥（30/31/32/34/35/3C/3D/3E/3F）参数: usage change key_version algorithm_id
write_key_after_admin 01 3F "$KEY_LOAD"     F0 FA 01 01   # 圈存
write_key_after_admin 02 3E "$KEY_PURCHASE" F0 FA 01 01   # 消费
write_key_after_admin 03 3D "$KEY_UNLOAD"   F0 FA 01 01   # 圈提
write_key_after_admin 04 3C "$KEY_OVERDRAW" F0 FA 01 01   # 修改透支限额
write_key_after_admin 05 34 "$KEY_INTERNAL" F0 FA 01 01   # 内部密钥（TAC/DTK，16 字节）
# 文件控制信息 BYTE7 默认写操作引用密钥标识 00；文件线路保护密钥类型为 36，
# 与外部认证密钥（类型 39，标识 00）按“类型+标识”区分，不冲突。
write_key_after_admin 00 36 "$KEY_LINE"     F0 FA FF 55   # 文件线路保护（next_state 固定 FF）
write_key_after_admin 07 38 "$KEY_RELOAD"   F0 FA FF 55   # 重装 PIN 密钥（next_state 固定 FF）
write_key_after_admin 00 3A "$PIN_HEX"      F0 EF 01 55   # 口令密钥（BCD 字节，change 固定 EF）
write_key_after_admin 09 30 "$LOGIN_KEY"    F0 FA 01 01   # 内部认证登录密钥（PAM 使用）
write_key_after_admin 0A 35 "$KEY_GREY"     F0 FA 01 01   # 灰锁密钥（如卡支持）

# ------------------------------ 4. 建立基本文件 ------------------------------
# 0015 / 0016：A8 = 0x28 | 0x80，要求写操作使用线路保护（DAMK）
create_after_admin "建立公共应用数据文件 0015（A8，30 字节）" \
  "createbin 0015 30 F0 F0 80"
create_after_admin "建立持卡人数据文件 0016（A8，39 字节）" \
  "createbin 0016 39 F0 F0 80"
# 0018：循环记录文件，10 条 × 23 字节；读权限 F1（需 PIN 状态>=1），写权限 EF（禁止外部写）
create_after_admin "建立交易明细文件 0018（循环，10×23）" \
  "createrec 0018 cyclic $TXN_RECORD_COUNT $TXN_RECORD_LEN F1 EF"
# 钱包必须在对应交易明细循环文件存在后建立，且控制信息 BYTE7 指向该记录文件 SFI
create_after_admin "建立 ED 钱包 $ED_WALLET_FID（交易记录 SFI=$TXN_RECORD_SFI）" \
  "createwallet $ED_WALLET_FID $WALLET_USAGE_PERM $TXN_RECORD_SFI"
create_after_admin "建立 EP 钱包 $EP_WALLET_FID（交易记录 SFI=$TXN_RECORD_SFI）" \
  "createwallet $EP_WALLET_FID $WALLET_USAGE_PERM $TXN_RECORD_SFI"

# ------------------------------ 5. 写初始数据 --------------------------------
write_protected_binary 0015 "$APP_DATA_0015" "写入 0015 初始数据（线路保护）"
write_protected_binary 0016 "$CARDHOLDER_DATA_0016" "写入 0016 初始数据（线路保护）"

# ------------------------------ 6. 发卡后校验 --------------------------------
if [[ "$RUN_SMOKE_TEST" == "1" ]]; then
  run_cli "校验 PIN（密钥 00）" \
    "verifypin 00 hex:$PIN_HEX"
  run_cli "查询 ED 钱包余额" \
    "balance ed"
  run_cli "查询 EP 钱包余额" \
    "balance ep"
fi

echo "发卡模板执行完成。"
echo "提示：后续可用 fmcos-login-card provision/update 更新登录密钥 09，并配置 pam_fmcos。"
