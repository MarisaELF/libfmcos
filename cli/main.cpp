#include "fmcos/commands.hpp"
#include "fmcos/crypto.hpp"
#include "fmcos/highlevel.hpp"
#include "fmcos/mock.hpp"
#include "fmcos/pcsc.hpp"
#include "fmcos/pn532.hpp"
#include "fmcos/transport.hpp"
#include "fmcos/types.hpp"

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <dlfcn.h>
#include <functional>
#include <iomanip>
#include <iostream>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <unistd.h>
#include <vector>

using namespace fmcos;

namespace {

// ---------------------------------------------------------------------------
// Small parsing / formatting helpers
// ---------------------------------------------------------------------------

struct UsageError : std::runtime_error {
    using std::runtime_error::runtime_error;
};

std::vector<std::string> tokenize(const std::string& line) {
    std::vector<std::string> tokens;
    std::string cur;
    bool in_token = false;
    char quote = 0;
    for (size_t i = 0; i < line.size(); ++i) {
        char c = line[i];
        if (quote) {
            if (c == quote) {
                quote = 0;
            } else if (c == '\\' && quote == '"' && i + 1 < line.size()) {
                cur.push_back(line[++i]);
            } else {
                cur.push_back(c);
            }
            in_token = true;
            continue;
        }
        if (c == '\'' || c == '"') {
            quote = c;
            in_token = true;
            continue;
        }
        if (std::isspace(static_cast<unsigned char>(c))) {
            if (in_token) {
                tokens.push_back(cur);
                cur.clear();
                in_token = false;
            }
            continue;
        }
        if (c == '\\' && i + 1 < line.size()) {
            cur.push_back(line[++i]);
            in_token = true;
            continue;
        }
        cur.push_back(c);
        in_token = true;
    }
    if (in_token) tokens.push_back(cur);
    return tokens;
}

uint32_t parse_u32(const std::string& s, const char* what = "value") {
    if (s.empty()) throw UsageError(std::string("missing ") + what);
    char* end = nullptr;
    errno = 0;
    unsigned long v = 0;
    if (s.size() > 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
        v = std::strtoul(s.c_str() + 2, &end, 16);
        if (end == s.c_str() + 2) throw UsageError(std::string("invalid ") + what + ": " + s);
    } else {
        v = std::strtoul(s.c_str(), &end, 10);
        if (end == s.c_str()) throw UsageError(std::string("invalid ") + what + ": " + s);
    }
    if (end != s.c_str() + s.size() || errno == ERANGE || v > 0xFFFFFFFFUL) {
        throw UsageError(std::string("invalid ") + what + ": " + s);
    }
    return static_cast<uint32_t>(v);
}

uint8_t parse_u8(const std::string& s, const char* what = "byte") {
    uint32_t v = parse_u32(s, what);
    if (v > 0xFF) throw UsageError(std::string(what) + " out of range: " + s);
    return static_cast<uint8_t>(v);
}

// Hexadecimal byte field (key id, permissions, P1/P2-like identifiers).
uint8_t parse_hex_u8(const std::string& s, const char* what = "byte") {
    if (s.empty()) throw UsageError(std::string("missing ") + what);
    std::string t = s;
    if (t.size() > 2 && t[0] == '0' && (t[1] == 'x' || t[1] == 'X')) t = t.substr(2);
    if (t.empty() || t.size() > 2) throw UsageError(std::string("invalid hexadecimal ") + what + ": " + s);
    for (char c : t) {
        if (!std::isxdigit(static_cast<unsigned char>(c))) {
            throw UsageError(std::string("invalid hexadecimal ") + what + ": " + s);
        }
    }
    return static_cast<uint8_t>(std::strtoul(t.c_str(), nullptr, 16));
}

uint16_t parse_u16(const std::string& s, const char* what = "value") {
    uint32_t v = parse_u32(s, what);
    if (v > 0xFFFF) throw UsageError(std::string(what) + " out of range: " + s);
    return static_cast<uint16_t>(v);
}

uint8_t parse_hex_byte(const std::string& s, const char* what = "byte") {
    try {
        Bytes b = from_hex(s);
        if (b.size() != 1) throw std::invalid_argument("wrong length");
        return b[0];
    } catch (...) {
        throw UsageError(std::string("invalid hexadecimal ") + what + ": " + s);
    }
}

uint16_t parse_fid(const std::string& s) {
    std::string t = s;
    if (t.size() > 2 && t[0] == '0' && (t[1] == 'x' || t[1] == 'X')) t = t.substr(2);
    try {
        Bytes b = from_hex(t);
        if (b.size() == 2) return read_be16(b.data());
        if (b.size() == 1) return b[0];
    } catch (...) {
    }
    // Fall back to decimal (e.g. "5633").
    uint32_t v = parse_u32(s, "FID");
    if (v > 0xFFFF) throw UsageError("FID out of range: " + s);
    return static_cast<uint16_t>(v);
}

Bytes parse_hex_bytes(const std::string& s, const char* what = "hex data") {
    try {
        return from_hex(s);
    } catch (const std::exception& e) {
        throw UsageError(std::string("invalid ") + what + " '" + s + "': " + e.what());
    }
}

Bytes parse_pin(const std::string& s) {
    if (s.rfind("hex:", 0) == 0) return parse_hex_bytes(s.substr(4), "PIN");
    return string_to_bytes(s);
}

// Remove an optional "--pin <pin-key-id> <pin>" option from a command's arguments.
// Returns true and fills key_id/pin when present.
bool take_pin_option(std::vector<std::string>& args, uint8_t& key_id, Bytes& pin) {
    for (size_t i = 0; i < args.size(); ++i) {
        if (args[i] == "--pin") {
            if (i + 2 >= args.size()) {
                throw UsageError("--pin 需要 <pin-key-id> <pin>");
            }
            key_id = parse_hex_u8(args[i + 1], "PIN key id");
            pin = parse_pin(args[i + 2]);
            args.erase(args.begin() + static_cast<long>(i),
                       args.begin() + static_cast<long>(i + 3));
            return true;
        }
    }
    return false;
}

// Assign optional PIN fields copied from a stripped --pin option.
template <typename Request>
void apply_pin_option(Request& req, bool has_pin, uint8_t pin_key_id, const Bytes& pin) {
    if (has_pin) {
        req.pin_key_id = pin_key_id;
        req.pin = pin;
    }
}

Bytes parse_date_arg(const std::string& s) {
    if (s.empty() || s == "-" || s == "now") {
        std::time_t t = std::time(nullptr);
        std::tm tm{};
        localtime_r(&t, &tm);
        return bcd_date(tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday);
    }
    if (s.find('-') != std::string::npos) {
        int y = 0, m = 0, d = 0;
        if (std::sscanf(s.c_str(), "%d-%d-%d", &y, &m, &d) != 3 || m < 1 || m > 12 ||
            d < 1 || d > 31) {
            throw UsageError("invalid date (use YYYY-MM-DD or packed BCD YYYYMMDD): " + s);
        }
        return bcd_date(y, m, d);
    }
    Bytes b = parse_hex_bytes(s, "date");
    if (b.size() != 4) throw UsageError("date must be 4 bytes (YYYYMMDD packed BCD): " + s);
    return b;
}

Bytes parse_time_arg(const std::string& s) {
    if (s.empty() || s == "-" || s == "now") {
        std::time_t t = std::time(nullptr);
        std::tm tm{};
        localtime_r(&t, &tm);
        return bcd_time(tm.tm_hour, tm.tm_min, tm.tm_sec);
    }
    if (s.find(':') != std::string::npos) {
        int h = 0, m = 0, sec = 0;
        if (std::sscanf(s.c_str(), "%d:%d:%d", &h, &m, &sec) != 3 || h < 0 || h > 23 ||
            m < 0 || m > 59 || sec < 0 || sec > 59) {
            throw UsageError("invalid time (use HH:MM:SS or packed BCD HHMMSS): " + s);
        }
        return bcd_time(h, m, sec);
    }
    Bytes b = parse_hex_bytes(s, "time");
    if (b.size() != 3) throw UsageError("time must be 3 bytes (HHMMSS packed BCD): " + s);
    return b;
}

WalletType parse_wallet(const std::string& s) {
    std::string t = s;
    std::transform(t.begin(), t.end(), t.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    if (t == "ed" || t == "01" || t == "0x01" || t == "1") return WalletType::ED;
    if (t == "ep" || t == "02" || t == "0x02" || t == "2") return WalletType::EP;
    throw UsageError("wallet must be 'ed' or 'ep': " + s);
}

std::string sw_hex(uint16_t sw) {
    char buf[8];
    std::snprintf(buf, sizeof(buf), "%04X", static_cast<unsigned>(sw));
    return buf;
}

void print_sw(const CommandResponse& r) {
    std::cout << "SW=" << sw_hex(r.sw()) << " (" << status_word_name(r.sw()) << ")\n";
}

void print_apdu_response(const ApduResponse& r) {
    if (!r.data.empty()) std::cout << "data=" << to_hex(r.data) << "\n";
    print_sw(CommandResponse{r.sw1, r.sw2, r.data});
}

void print_bytes(const char* label, const Bytes& b) {
    std::cout << label << "=" << to_hex(b) << "\n";
}

bool printable_ascii(const Bytes& b) {
    if (b.empty()) return false;
    for (uint8_t c : b) {
        if (c < 0x20 || c > 0x7E) return false;
    }
    return true;
}

// ---------------------------------------------------------------------------
// Minimal dynamic readline wrapper (no build-time readline dependency)
// ---------------------------------------------------------------------------

class ReadlineCompat {
public:
    using CompletionProvider =
        std::function<std::vector<std::string>(const std::string& line, int start, int end)>;

    ReadlineCompat() = default;
    ~ReadlineCompat() = default;

    bool load() {
        if (handle_) return true;
        handle_ = dlopen("libreadline.so.8", RTLD_NOW | RTLD_LOCAL);
        if (!handle_) handle_ = dlopen("libreadline.so", RTLD_NOW | RTLD_LOCAL);
        if (!handle_) return false;
        auto sym = [&](const char* name) -> void* {
            void* p = dlsym(handle_, name);
            if (!p) throw std::runtime_error(std::string("readline missing symbol: ") + name);
            return p;
        };
        try {
            readline_fn_ = reinterpret_cast<char* (*)(const char*)>(sym("readline"));
            add_history_fn_ = reinterpret_cast<void (*)(const char*)>(sym("add_history"));
            matches_fn_ = reinterpret_cast<char** (*)(const char*, char* (*)(const char*, int))>(
                sym("rl_completion_matches"));
            attempted_fn_slot_ = reinterpret_cast<CompletionFn*>(
                sym("rl_attempted_completion_function"));
            over_slot_ = reinterpret_cast<int*>(sym("rl_attempted_completion_over"));
            line_buffer_slot_ = reinterpret_cast<char**>(sym("rl_line_buffer"));
            point_slot_ = reinterpret_cast<int*>(sym("rl_point"));
            startup_hook_slot_ =
                reinterpret_cast<int (**)(void)>(sym("rl_startup_hook"));
        } catch (...) {
            dlclose(handle_);
            handle_ = nullptr;
            return false;
        }
        original_attempted_ = *attempted_fn_slot_;
        *attempted_fn_slot_ = &ReadlineCompat::completion_trampoline;
        g_instance_ = this;
        return true;
    }

    void set_completion_provider(CompletionProvider provider) {
        provider_ = std::move(provider);
    }

    std::optional<std::string> read_line(const std::string& prompt) {
        if (!readline_fn_) return std::nullopt;
        char* line = readline_fn_(prompt.c_str());
        if (!line) return std::nullopt;
        std::string result(line);
        std::free(line);
        if (!result.empty() && add_history_fn_) add_history_fn_(result.c_str());
        return result;
    }

    void on_startup(std::function<void()> cb) {
        startup_cb_ = std::move(cb);
        if (startup_hook_slot_) {
            *startup_hook_slot_ = &ReadlineCompat::startup_callback;
        }
    }

private:
    using CompletionFn = char** (*)(const char*, int, int);
    using GeneratorFn = char* (*)(const char*, int);

    char** completion_impl(const char* text, int start, int end) {
        if (!provider_) return nullptr;
        if (over_slot_) *over_slot_ = 1;
        std::string line = line_buffer_slot_ && *line_buffer_slot_ ? *line_buffer_slot_ : "";
        std::vector<std::string> candidates = provider_(line, start, end);
        if (candidates.empty()) return nullptr;
        std::string prefix(text ? text : "");
        candidates_.clear();
        for (const auto& c : candidates) {
            if (c.size() >= prefix.size() &&
                std::equal(prefix.begin(), prefix.end(), c.begin())) {
                candidates_.push_back(c);
            }
        }
        if (candidates_.empty()) return nullptr;
        index_ = 0;
        return matches_fn_(text, &ReadlineCompat::generator_trampoline);
    }

    static char** completion_trampoline(const char* text, int start, int end) {
        if (!g_instance_) return nullptr;
        return g_instance_->completion_impl(text, start, end);
    }

    char* generator_impl(const char* /*text*/, int state) {
        if (state == 0) index_ = 0;
        if (index_ >= candidates_.size()) return nullptr;
        const std::string& candidate = candidates_[index_++];
        return ::strdup(candidate.c_str());
    }

    static char* generator_trampoline(const char* text, int state) {
        if (!g_instance_) return nullptr;
        return g_instance_->generator_impl(text, state);
    }

    static int startup_callback() {
        if (g_instance_ && g_instance_->startup_cb_) g_instance_->startup_cb_();
        return 0;
    }

    void* handle_ = nullptr;
    char* (*readline_fn_)(const char*) = nullptr;
    void (*add_history_fn_)(const char*) = nullptr;
    char** (*matches_fn_)(const char*, char* (*)(const char*, int)) = nullptr;
    CompletionFn* attempted_fn_slot_ = nullptr;
    CompletionFn original_attempted_ = nullptr;
    int* over_slot_ = nullptr;
    char** line_buffer_slot_ = nullptr;
    int* point_slot_ = nullptr;
    int (**startup_hook_slot_)(void) = nullptr;

    CompletionProvider provider_;
    std::vector<std::string> candidates_;
    size_t index_ = 0;
    std::function<void()> startup_cb_;
    static ReadlineCompat* g_instance_;
};

ReadlineCompat* ReadlineCompat::g_instance_ = nullptr;

// Global access for completion keyword lookup (set by Cli).
std::vector<std::string> g_command_names;

// ---------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------

struct GreyLockState {
    GreyLockTransactionResult result;
    WalletType wallet = WalletType::ED;
};

struct PendingGreyUnlockState {
    InitializeForGreyUnlockResponse init;
    bool valid = false;
};

class Cli {
public:
    Cli() { register_commands(); }
    ~Cli() = default;

    bool trace_enabled = false;
    bool hint_enabled = true;
    bool use_readline = false;

    void set_trace(bool on) {
        trace_enabled = on;
        if (on) {
            card_.set_trace([](bool outgoing, const Bytes& apdu) {
                std::cerr << (outgoing ? "[APDU >>] " : "[APDU <<] ")
                          << to_hex(apdu, true, true) << "\n";
            });
        } else {
            card_.clear_trace();
        }
    }

    bool set_backend(const std::string& name, const std::string& arg = "",
                     uint32_t seed = 0) {
        try {
            if (name == "mock" || name == "demo") {
                auto mock = std::make_unique<MockCard>();
                if (name == "demo") mock->install_demo();
                else mock->reset();
                if (seed) mock->set_random_seed(seed);
                mock_ = std::move(mock);
                pn532_.reset();
                pcsc_.reset();
                card_.set_transport(mock_->transport());
                backend_name_ = name;
                return true;
            }
            if (name == "pn532") {
                auto pn = std::make_unique<Pn532>();
                Pn532::Options opt;
                if (!arg.empty()) opt.device = arg;
                pn->open(opt);
                pn->sam_configuration();
                pn532_ = std::move(pn);
                mock_.reset();
                pcsc_.reset();
                card_.set_transport(pn532_->transport());
                backend_name_ = "pn532";
                try {
                    auto uids = pn532_->list_passive_targets();
                    std::cout << "PN532 opened " << opt.device << ", targets=" << uids.size()
                              << "\n";
                } catch (const std::exception& e) {
                    std::cout << "PN532 opened " << opt.device
                              << " (card poll failed: " << e.what() << ")\n";
                }
                return true;
            }
            if (name == "pcsc") {
                auto pcsc = std::make_unique<Pcsc>();
                pcsc->connect(arg);
                pcsc_ = std::move(pcsc);
                mock_.reset();
                pn532_.reset();
                card_.set_transport(pcsc_->transport());
                backend_name_ = "pcsc";
                return true;
            }
            throw std::runtime_error("unknown backend '" + name +
                                     "' (expected mock, demo, pn532 or pcsc)");
        } catch (const std::exception& e) {
            std::cout << "backend error: " << e.what() << "\n";
            return false;
        }
    }

    std::string backend_name() const { return backend_name_; }

    void print_banner() {
        std::cout << "FMCOS CLI - backend: " << backend_name_
                  << " | 输入 help 查看命令，exit 退出\n";
        if (hint_enabled) {
            std::cout << "提示: Tab 补全命令/关键字，help <命令> 查看用法，"
                         "trace on 打开 APDU 交互打印\n";
        }
    }

    int execute_line(const std::string& line) {
        auto tokens = tokenize(line);
        if (tokens.empty()) return 0;
        const std::string& cmd = tokens[0];
        auto it = commands_.find(cmd);
        if (it == commands_.end()) {
            std::cout << "未知命令: " << cmd << "\n";
            if (hint_enabled) {
                std::string suggestion = closest_command(cmd);
                if (!suggestion.empty()) {
                    std::cout << "提示: 是否想输入 '" << suggestion << "'？\n";
                } else {
                    std::cout << "提示: 输入 help 查看所有命令。\n";
                }
            }
            return 1;
        }
        try {
            std::vector<std::string> args(tokens.begin() + 1, tokens.end());
            bool ok = (this->*(it->second.handler))(args);
            return ok ? 0 : 1;
        } catch (const UsageError& e) {
            std::cout << "错误: " << e.what() << "\n";
            if (hint_enabled) {
                std::cout << "提示: 用法: " << it->second.usage << "\n";
            }
            return 1;
        } catch (const std::exception& e) {
            std::cout << "错误: " << e.what() << "\n";
            return 1;
        }
    }

    std::vector<std::string> complete(const std::string& line, int start, int end) {
        (void)end;
        std::vector<std::string> candidates;
        // Find word being completed and its index.
        std::string before = line.substr(0, static_cast<size_t>(std::max(start, 0)));
        auto toks = tokenize(before);
        int word_index = static_cast<int>(toks.size());
        bool in_word = !before.empty() &&
                       !std::isspace(static_cast<unsigned char>(before.back()));
        if (!in_word) ++word_index;
        std::string current;
        if (start >= 0 && start <= static_cast<int>(line.size())) {
            size_t s = static_cast<size_t>(start);
            size_t e = static_cast<size_t>(std::min(end, static_cast<int>(line.size())));
            if (s <= line.size() && e >= s) current = line.substr(s, e - s);
        }
        bool first_word = toks.empty() || (toks.size() == 1 && in_word);
        if (first_word) {
            for (const auto& n : g_command_names) {
                if (n.rfind(current, 0) == 0) candidates.push_back(n);
            }
            return candidates;
        }
        const std::string& cmd = toks[0];
        // toks[0] is the command; current word is argument (toks.size() - 1).
        int arg_index = std::max(0, static_cast<int>(toks.size()) - 1);
        auto add_words = [&](std::initializer_list<const char*> words) {
            for (const char* w : words) {
                std::string sw(w);
                if (sw.rfind(current, 0) == 0) candidates.push_back(sw);
            }
        };
        if (cmd == "select" && arg_index == 0) {
            add_words({"fid", "name", "namehex", "mf"});
        } else if ((cmd == "backend") && arg_index == 0) {
            add_words({"mock", "demo", "pn532", "pcsc"});
        } else if ((cmd == "trace" || cmd == "hint" || cmd == "lp" || cmd == "lpenc") &&
                   arg_index == 0) {
            add_words({"on", "off"});
            if (cmd == "lp") add_words({"key", "status"});
        } else if (cmd == "lpkey" && arg_index == 0) {
            // no keyword completion; hex key typed manually
        } else if (cmd == "internal" && arg_index == 0) {
            add_words({"encrypt", "decrypt", "mac"});
        } else if (cmd == "writekey" && arg_index == 0) {
            add_words({"add", "update", "raw"});
        } else if ((cmd == "readrecord") && arg_index == 1) {
            add_words({"tag", "record"});
        } else if ((cmd == "updaterecord") && arg_index == 2) {
            add_words({"first", "last", "next", "previous", "record"});
        } else if ((cmd == "cardblock" || cmd == "appblock" || cmd == "appunblock" ||
                    cmd == "pinunblock" || cmd == "reloadpin") &&
                   arg_index == 0) {
            add_words({"auto", "raw"});
        } else if ((cmd == "load" || cmd == "purchase" || cmd == "unload" ||
                    cmd == "greylock" || cmd == "initload" || cmd == "initpurchase" ||
                    cmd == "initunload" || cmd == "initgrey" || cmd == "initgreyunlock" ||
                    cmd == "balance") &&
                   arg_index == 0) {
            add_words({"ed", "ep"});
        } else if (cmd == "capp" && arg_index == 0) {
            // no wallet arg for capp
        } else if (cmd == "scan") {
            if (current.rfind("-", 0) == 0) {
                add_words({"--start-fid", "--start-name", "--start-name-hex", "--recursive",
                           "--no-recursive", "--depth", "--fids", "--fid-range"});
            }
        } else if (cmd == "createdf" || cmd == "createbin" || cmd == "createrec" ||
                   cmd == "createwallet" || cmd == "createkeyfile") {
            if (cmd == "createrec" && arg_index == 1) {
                add_words({"fixed", "var", "cyclic"});
            }
        }
        (void)word_index;
        return candidates;
    }

    void set_readline_startup_hint(std::function<void()> cb) {
        if (readline_) readline_->on_startup(std::move(cb));
    }

    ReadlineCompat* readline() { return readline_.get(); }

    bool load_readline() {
        auto rl = std::make_unique<ReadlineCompat>();
        if (!rl->load()) return false;
        rl->set_completion_provider(
            [this](const std::string& line, int start, int end) {
                return complete(line, start, end);
            });
        readline_ = std::move(rl);
        return true;
    }

private:
    struct CommandSpec {
        std::string name;
        std::string usage;
        std::string summary;
        bool (Cli::*handler)(const std::vector<std::string>&) = nullptr;
        std::string category;
    };

    Card card_;
    std::unique_ptr<MockCard> mock_;
    std::unique_ptr<Pn532> pn532_;
    std::unique_ptr<Pcsc> pcsc_;
    std::unique_ptr<ReadlineCompat> readline_;
    std::string backend_name_ = "demo";
    std::map<std::string, CommandSpec> commands_;
    std::string current_category_ = "其他";
    std::vector<std::string> category_order_;

    Bytes last_challenge_;
    bool lp_enabled_ = false;
    bool lp_encrypt_ = false;
    Bytes lp_key_;
    GreyLockState last_grey_lock_;
    PendingGreyUnlockState grey_unlock_state_;

    LineProtection protection() const {
        LineProtection lp;
        if (!lp_enabled_) return lp;
        lp.enabled = true;
        lp.encrypt = lp_encrypt_;
        lp.key = lp_key_;
        lp.challenge = last_challenge_;
        return lp;
    }

    void set_category(const std::string& category) {
        current_category_ = category;
        if (std::find(category_order_.begin(), category_order_.end(), category) ==
            category_order_.end()) {
            category_order_.push_back(category);
        }
    }

    void add_command(const std::string& name, const std::string& usage,
                     const std::string& summary, bool (Cli::*handler)(const std::vector<std::string>&)) {
        commands_[name] = CommandSpec{name, usage, summary, handler, current_category_};
        g_command_names.push_back(name);
    }

    void require_args(const std::vector<std::string>& args, size_t min, size_t max) const {
        if (args.size() < min || args.size() > max) {
            throw UsageError(args.size() < min ? "参数过少" : "参数过多");
        }
    }

    std::string closest_command(const std::string& word) const {
        std::string best;
        size_t best_dist = 3;
        for (const auto& kv : commands_) {
            size_t d = edit_distance(word, kv.first);
            if (d < best_dist) {
                best_dist = d;
                best = kv.first;
            }
        }
        return best;
    }

    static size_t edit_distance(const std::string& a, const std::string& b) {
        std::vector<size_t> prev(b.size() + 1), cur(b.size() + 1);
        for (size_t j = 0; j <= b.size(); ++j) prev[j] = j;
        for (size_t i = 1; i <= a.size(); ++i) {
            cur[0] = i;
            for (size_t j = 1; j <= b.size(); ++j) {
                size_t cost = a[i - 1] == b[j - 1] ? 0 : 1;
                cur[j] = std::min({prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost});
            }
            std::swap(prev, cur);
        }
        return prev[b.size()];
    }

    static std::string mode_name(RecordSearchMode mode) {
        switch (mode) {
            case RecordSearchMode::First: return "first";
            case RecordSearchMode::Last: return "last";
            case RecordSearchMode::Next: return "next";
            case RecordSearchMode::Previous: return "previous";
            case RecordSearchMode::RecordNumber: return "record";
        }
        return "record";
    }

    static RecordSearchMode parse_search_mode(const std::string& s) {
        if (s == "first" || s == "0") return RecordSearchMode::First;
        if (s == "last" || s == "1") return RecordSearchMode::Last;
        if (s == "next" || s == "2") return RecordSearchMode::Next;
        if (s == "previous" || s == "prev" || s == "3") return RecordSearchMode::Previous;
        if (s == "record" || s == "4") return RecordSearchMode::RecordNumber;
        throw UsageError("record search mode must be first/last/next/previous/record: " + s);
    }

    static std::string date_to_string(const Bytes& b) {
        if (b.size() != 4) return to_hex(b);
        char buf[16];
        std::snprintf(buf, sizeof(buf), "%02X%02X-%02X-%02X", b[0], b[1], b[2], b[3]);
        return buf;
    }

    static std::string time_to_string(const Bytes& b) {
        if (b.size() != 3) return to_hex(b);
        char buf[16];
        std::snprintf(buf, sizeof(buf), "%02X:%02X:%02X", b[0], b[1], b[2]);
        return buf;
    }

    // ------------------------------------------------------------- commands

    void register_commands() {
        set_category("系统与调试");
        add_command("help", "help [command]", "显示帮助或某命令用法",
                    &Cli::cmd_help);
        add_command("exit", "exit", "退出 CLI", &Cli::cmd_exit);
        add_command("quit", "quit", "退出 CLI", &Cli::cmd_exit);
        add_command("status", "status", "显示当前后端、跟踪、线路保护等状态",
                    &Cli::cmd_status);
        add_command("trace", "trace [on|off]", "打开/关闭 APDU 交互打印（输出到 stderr）",
                    &Cli::cmd_trace);
        add_command("hint", "hint [on|off]", "打开/关闭提示和建议", &Cli::cmd_hint);
        add_command("backend", "backend <mock|demo|pn532|pcsc> [device|reader]",
                    "切换传输后端（demo 为内置示例卡）", &Cli::cmd_backend);
        add_command("keys", "keys", "显示内置 demo 卡的默认密钥和文件布局", &Cli::cmd_keys);
        add_command("apdu", "apdu <respond-apdu-hex>", "发送任意原始 APDU",
                    &Cli::cmd_apdu);
        add_command("raw", "raw <cla> <ins> <p1> <p2> [data-hex] [le]",
                    "按字段构造并发送 APDU（cla/ins/p1/p2 为十六进制）", &Cli::cmd_raw);

        set_category("安全认证与线路保护");
        add_command("getchallenge", "getchallenge [le]", "GET CHALLENGE 并保存随机数供线路保护使用",
                    &Cli::cmd_getchallenge);
        add_command("external", "external <key-id> <encrypted-8-byte-hex>",
                    "EXTERNAL AUTHENTICATE", &Cli::cmd_external);
        add_command("auth", "auth <key-id> <key-hex> [challenge-len]",
                    "高层外部认证：GET CHALLENGE + 加密 + EXTERNAL AUTHENTICATE",
                    &Cli::cmd_auth);
        add_command("internal", "internal <encrypt|decrypt|mac> <key-id> <data-hex>",
                    "INTERNAL AUTHENTICATE", &Cli::cmd_internal);

        set_category("文件操作");
        add_command("select", "select <fid <FID>|name <ascii>|namehex <hex>|mf>",
                    "选择文件/目录", &Cli::cmd_select);
        add_command("read", "read <offset> <length> [short-fid]",
                    "READ BINARY", &Cli::cmd_read);
        add_command("write", "write <offset> <data-hex> [short-fid]",
                    "UPDATE BINARY", &Cli::cmd_write);
        add_command("readrecord", "readrecord <p1> [tag|record] [le] [short-fid]",
                    "READ RECORD", &Cli::cmd_readrecord);
        add_command("updaterecord",
                    "updaterecord <p1> [short-fid] [first|last|next|previous|record] <data-hex>",
                    "UPDATE RECORD", &Cli::cmd_updaterecord);
        add_command("appendrecord", "appendrecord <data-hex> [short-fid]",
                    "APPEND RECORD", &Cli::cmd_appendrecord);
        set_category("密钥与 PIN 管理");
        add_command("verifypin", "verifypin <key-id <pin>", "VERIFY PIN", &Cli::cmd_verifypin);
        set_category("文件操作");
        add_command("erase", "erase", "ERASE DF", &Cli::cmd_erase);
        set_category("密钥与 PIN 管理");
        add_command("writekey",
                    "writekey <add|update> <key-id> <key-type> <key-hex> [usage] [change] "
                    "[next|version] [errcnt|algo] | writekey raw <p1> <key-id> <data-hex>",
                    "WRITE KEY（对称密钥类型 30-3F 的第 7/8 参数为版本号/算法标识）",
                    &Cli::cmd_writekey);
        set_category("文件操作");
        add_command("createdf",
                    "createdf <fid> <space> <name-or-hex:name> [create-perm] [erase-perm] [app-fid] [prot-flags]",
                    "CREATE FILE (DF)", &Cli::cmd_createdf);
        add_command("createbin",
                    "createbin <fid> <space> [read-perm] [write-perm] [prot-flags]",
                    "CREATE FILE (binary)", &Cli::cmd_createbin);
        add_command("createrec",
                    "createrec <fid> <fixed|var|cyclic> <count> <record-len> [read-perm] [write-perm] [prot-flags]",
                    "CREATE FILE (record)", &Cli::cmd_createrec);
        add_command("createwallet", "createwallet <fid> [usage-perm] [txn-record-sfi]",
                    "CREATE FILE (wallet)", &Cli::cmd_createwallet);
        add_command("createkeyfile", "createkeyfile <fid> <space> <df-short-id> [add-perm]",
                    "CREATE FILE (key file)", &Cli::cmd_createkeyfile);

        set_category("卡片与应用管理");
        add_command("cardblock", "cardblock <auto <line-key-hex>|raw <mac4-hex>>",
                    "CARD BLOCK", &Cli::cmd_cardblock);
        add_command("appblock", "appblock <auto <line-key-hex>|raw <mac4-hex>> [permanent]",
                    "APPLICATION BLOCK", &Cli::cmd_appblock);
        add_command("appunblock", "appunblock <auto <line-key-hex>|raw <mac4-hex>>",
                    "APPLICATION UNBLOCK", &Cli::cmd_appunblock);
        set_category("密钥与 PIN 管理");
        add_command("pinunblock",
                    "pinunblock <auto <key-id> <new-pin> <line-key-hex>|raw <key-id> <encrypted-hex> <mac4-hex>>",
                    "PIN UNBLOCK", &Cli::cmd_pinunblock);
        add_command("reloadpin",
                    "reloadpin <key-id> <new-pin> <reload-key-hex>",
                    "RELOAD PIN（自动计算 MAC）", &Cli::cmd_reloadpin);
        add_command("changepin", "changepin <key-id> <old-pin> <new-pin>",
                    "CHANGE PIN（明文）", &Cli::cmd_changepin);

        set_category("交易（高层）");
        add_command("load",
                    "load <ed|ep> <key-id> <key-hex> <amount> <terminal-hex> [host-date|-] [host-time|-] [--pin <pin-key-id> <pin>]",
                    "高层圈存交易（INITIALIZE FOR LOAD + CREDIT FOR LOAD）",
                    &Cli::cmd_load);
        add_command("purchase",
                    "purchase <ed|ep> <key-id> <key-hex> <amount> <terminal-hex> <txn-seq> [date|-] [time|-] [--pin <pin-key-id> <pin>]",
                    "高层消费交易（ED/EP）", &Cli::cmd_purchase);
        add_command("capp",
                    "capp <key-id> <key-hex> <amount> <terminal-hex> <txn-seq> [date|-] [time|-] [p1:sfi:data-hex ...] [--pin <pin-key-id> <pin>]",
                    "复合应用消费交易（CAPP）", &Cli::cmd_capp);
        add_command("unload",
                    "unload <ed|ep> <key-id> <key-hex> <amount> <terminal-hex> [host-date|-] [host-time|-] [--pin <pin-key-id> <pin>]",
                    "高层圈提交易", &Cli::cmd_unload);
        add_command("cash",
                    "cash <key-id> <key-hex> <amount> <terminal-hex> <txn-seq> [date|-] [time|-] [--pin <pin-key-id> <pin>]",
                    "高层取现交易", &Cli::cmd_cash);
        add_command("updoverdraw",
                    "updoverdraw <key-id> <key-hex> <new-limit> <terminal-hex> [date|-] [time|-] [--pin <pin-key-id> <pin>]",
                    "高层修改透支限额交易", &Cli::cmd_updoverdraw);
        add_command("greylock",
                    "greylock <ed|ep> <key-id> <grey-key-hex> <terminal-hex> <txn-seq> <random4-hex> [date|-] [time|-] [--pin <pin-key-id> <pin>]",
                    "高层灰锁交易（保存过程密钥供 debitunlock 使用）", &Cli::cmd_greylock);
        add_command("debitunlock",
                    "debitunlock <amount> <offline-seq> <terminal-hex> <txn-seq> [date] [time]",
                    "高层解扣（使用上一次 greylock 的过程密钥）", &Cli::cmd_debitunlock);
        add_command("greyunlock",
                    "greyunlock <ed|ep> <key-id> <terminal-hex> <amount> <mac2-hex> [date] [time]",
                    "灰锁解扣初始化 + GREY UNLOCK", &Cli::cmd_greyunlock);
        add_command("balance", "balance [ed|ep]", "GET BALANCE（高层，返回数值）",
                    &Cli::cmd_balance);
        add_command("getprove", "getprove <txn-type> <txn-seq>",
                    "GET TRANSACTION PROVE", &Cli::cmd_getprove);

        // Low-level transaction commands for scripted use / debugging.
        set_category("交易（低层）");
        add_command("initload", "initload <ed|ep> <key-id> <amount> <terminal-hex> [--pin <pin-key-id> <pin>]",
                    "INITIALIZE FOR LOAD", &Cli::cmd_initload);
        add_command("creditload", "creditload <date> <time> <mac2-hex>",
                    "CREDIT FOR LOAD", &Cli::cmd_creditload);
        add_command("initpurchase", "initpurchase <ed|ep> <key-id> <amount> <terminal-hex>",
                    "INITIALIZE FOR PURCHASE", &Cli::cmd_initpurchase);
        add_command("debit", "debit <txn-seq> <date> <time> <mac1-hex>",
                    "DEBIT FOR PURCHASE/CAPP/CASH", &Cli::cmd_debit);
        add_command("initcapp", "initcapp <key-id> <amount> <terminal-hex>",
                    "INITIALIZE FOR CAPP PURCHASE", &Cli::cmd_initcapp);
        add_command("initunload", "initunload <ed|ep> <key-id> <amount> <terminal-hex>",
                    "INITIALIZE FOR UNLOAD", &Cli::cmd_initunload);
        add_command("creditunload", "creditunload <date> <time> <mac2-hex>",
                    "CREDIT FOR UNLOAD", &Cli::cmd_creditunload);
        add_command("initcash", "initcash <key-id> <amount> <terminal-hex>",
                    "INITIALIZE FOR CASH WITHDRAW", &Cli::cmd_initcash);
        add_command("initupdate", "initupdate <key-id> <terminal-hex>",
                    "INITIALIZE FOR UPDATE", &Cli::cmd_initupdate);
        add_command("updateoverdraw", "updateoverdraw <new-limit> <date> <time> <mac2-hex>",
                    "UPDATE OVERDRAW LIMIT", &Cli::cmd_updateoverdraw);
        add_command("initgrey", "initgrey <ed|ep> <key-id> <terminal-hex>",
                    "INITIALIZE FOR GREY LOCK", &Cli::cmd_initgrey);
        add_command("initgreyunlock", "initgreyunlock <ed|ep> <key-id> <terminal-hex>",
                    "INITIALIZE FOR GREY UNLOCK", &Cli::cmd_initgreyunlock);
        set_category("原始封装命令");
        add_command("getresponse", "getresponse <le>", "GET RESPONSE", &Cli::cmd_getresponse);
        add_command("unblock", "unblock <p1> <p2> [data-hex] [le]", "UNBLOCK 原始封装",
                    &Cli::cmd_unblock);
        add_command("pull", "pull <p1> <p2> [data-hex] [le]", "PULL 原始封装", &Cli::cmd_pull);
        add_command("charge", "charge <p1> <p2> [data-hex] [le]", "CHARGE 原始封装",
                    &Cli::cmd_charge);

        set_category("目录扫描");
        add_command("scan",
                    "scan [--start-fid FID | --start-name ASCII | --start-name-hex HEX] "
                    "[--recursive|--no-recursive] [--depth N] [--fids A,B,...] [--fid-range BEG-END]",
                    "枚举 SELECT FID 扫描目录并输出 JSON", &Cli::cmd_scan);

        set_category("安全认证与线路保护");
        add_command("lp", "lp <on|off|status|key <key-hex>>",
                    "线路保护配置（配合 getchallenge 使用）", &Cli::cmd_lp);
        add_command("lpenc", "lpenc <on|off>", "打开/关闭线路加密", &Cli::cmd_lpenc);
        add_command("lpkey", "lpkey <key-hex>", "设置线路保护密钥", &Cli::cmd_lpkey);
    }

    // ------------------------------------------------------------ meta

    bool cmd_help(const std::vector<std::string>& args) {
        if (args.empty()) {
            std::map<std::string, std::vector<std::string>> grouped;
            for (const auto& kv : commands_) {
                grouped[kv.second.category].push_back(kv.first);
            }
            std::cout << "可用命令:\n";
            for (const auto& category : category_order_) {
                auto it = grouped.find(category);
                if (it == grouped.end()) continue;
                auto names = it->second;
                std::sort(names.begin(), names.end());
                std::cout << "\n[" << category << "]\n";
                for (const auto& name : names) {
                    const auto& spec = commands_.at(name);
                    std::cout << "  " << std::left << std::setw(18) << spec.name
                              << spec.summary << "\n";
                }
            }
            std::cout << "\n使用 help <命令> 查看具体用法。\n";
            return true;
        }
        auto it = commands_.find(args[0]);
        if (it == commands_.end()) {
            std::cout << "未知命令: " << args[0] << "\n";
            return false;
        }
        std::cout << "类别: " << it->second.category << "\n"
                  << "用法: " << it->second.usage << "\n"
                  << "说明: " << it->second.summary << "\n";
        return true;
    }

    bool cmd_exit(const std::vector<std::string>& args) {
        require_args(args, 0, 0);
        std::cout << "bye\n";
        return false;
    }

    bool is_exit_command(const std::vector<std::string>& args) const {
        (void)args;
        return false;
    }

    bool cmd_status(const std::vector<std::string>& args) {
        require_args(args, 0, 0);
        std::cout << "backend=" << backend_name_ << "\n"
                  << "trace=" << (trace_enabled ? "on" : "off") << "\n"
                  << "hint=" << (hint_enabled ? "on" : "off") << "\n"
                  << "readline=" << (readline_ ? "on" : "off") << "\n"
                  << "line_protection=" << (lp_enabled_ ? "on" : "off")
                  << " encrypt=" << (lp_encrypt_ ? "on" : "off")
                  << " key=" << (lp_key_.empty() ? "-" : to_hex(lp_key_))
                  << " challenge="
                  << (last_challenge_.empty() ? "-" : to_hex(last_challenge_)) << "\n";
        return true;
    }

    bool cmd_trace(const std::vector<std::string>& args) {
        require_args(args, 0, 1);
        bool on = !trace_enabled;
        if (!args.empty()) {
            if (args[0] == "on") on = true;
            else if (args[0] == "off") on = false;
            else throw UsageError("trace argument must be on or off");
        }
        set_trace(on);
        std::cout << "trace=" << (on ? "on" : "off") << "\n";
        return true;
    }

    bool cmd_hint(const std::vector<std::string>& args) {
        require_args(args, 0, 1);
        if (args.empty()) hint_enabled = !hint_enabled;
        else if (args[0] == "on") hint_enabled = true;
        else if (args[0] == "off") hint_enabled = false;
        else throw UsageError("hint argument must be on or off");
        std::cout << "hint=" << (hint_enabled ? "on" : "off") << "\n";
        return true;
    }

    bool cmd_backend(const std::vector<std::string>& args) {
        require_args(args, 1, 2);
        return set_backend(args[0], args.size() > 1 ? args[1] : "");
    }

    bool cmd_keys(const std::vector<std::string>& args) {
        require_args(args, 0, 0);
        std::cout << "内置 demo 卡（backend demo）：\n"
                  << "  文件: MF 3F00, ADF 3F01 (name A00000000386980701), 子目录 3F02 (SUBAPP.01)\n"
                  << "        ED 钱包 0001 (初始 10000), EP 钱包 0002 (初始 5000)\n"
                  << "        二进制 0015, 循环记录 0018, 子目录二进制 0003, 密钥文件 0010\n"
                  << "  密钥（key-id -> 8 字节 hex）:\n"
                  << "    00: 0102030405060708  (外部认证)\n"
                  << "    01: 1111111111111111  (圈存)\n"
                  << "    02: 2222222222222222  (消费/取现)\n"
                  << "    03: 3333333333333333  (圈提)\n"
                  << "    04: 4444444444444444  (修改透支)\n"
                  << "    05: 5555555555555555  (灰锁)\n"
                  << "    06: 6666666666666666  (重装 PIN)\n"
                  << "    07: 8888888888888888  (线路保护 / MAC)\n"
                  << "    08: PIN 123456 (3 次机会)\n";
        return true;
    }

    bool cmd_apdu(const std::vector<std::string>& args) {
        require_args(args, 1, 1);
        Bytes apdu = parse_hex_bytes(args[0], "APDU");
        ApduResponse r = card_.transmit(apdu);
        print_apdu_response(r);
        return r.ok() || r.warning();
    }

    bool cmd_raw(const std::vector<std::string>& args) {
        if (args.size() < 4 || args.size() > 6) throw UsageError("参数数量错误");
        uint8_t cla = parse_hex_byte(args[0], "CLA");
        uint8_t ins = parse_hex_byte(args[1], "INS");
        uint8_t p1 = parse_hex_byte(args[2], "P1");
        uint8_t p2 = parse_hex_byte(args[3], "P2");
        Bytes data;
        if (args.size() >= 5) data = parse_hex_bytes(args[4], "data");
        std::optional<uint8_t> le;
        if (args.size() >= 6) le = parse_u8(args[5], "Le");
        ApduResponse r = card_.send(cla, ins, p1, p2, data, le);
        print_apdu_response(r);
        return r.ok() || r.warning();
    }

    // ---------------------------------------------------------- security

    bool cmd_getchallenge(const std::vector<std::string>& args) {
        require_args(args, 0, 1);
        uint8_t le = args.empty() ? 0x04 : parse_u8(args[0], "Le");
        auto r = get_challenge(card_, le);
        print_sw(r);
        if (r.ok()) {
            print_bytes("random", r.random);
            last_challenge_ = r.random;
        }
        return r.ok();
    }

    bool cmd_external(const std::vector<std::string>& args) {
        require_args(args, 2, 2);
        uint8_t key_id = parse_hex_u8(args[0], "key id");
        Bytes enc = parse_hex_bytes(args[1], "encrypted random");
        auto r = external_authenticate(card_, key_id, enc);
        print_sw(r);
        return r.ok();
    }

    bool cmd_auth(const std::vector<std::string>& args) {
        require_args(args, 2, 3);
        uint8_t key_id = parse_hex_u8(args[0], "key id");
        Bytes key = parse_hex_bytes(args[1], "key");
        uint8_t len = args.size() > 2 ? parse_u8(args[2], "challenge length") : 4;
        auto r = external_authenticate_with_key(card_, key_id, key, len);
        std::cout << "challenge_sw=" << sw_hex(r.challenge.sw()) << "\n";
        if (r.challenge.ok()) {
            print_bytes("challenge", r.challenge.random);
            last_challenge_ = r.challenge.random;
        }
        if (!r.encrypted_random.empty()) print_bytes("encrypted_random", r.encrypted_random);
        std::cout << "auth_sw=" << sw_hex(r.authenticate.sw()) << " ("
                  << status_word_name(r.authenticate.sw()) << ")\n";
        std::cout << "success=" << (r.success() ? "true" : "false") << "\n";
        return r.success();
    }

    bool cmd_internal(const std::vector<std::string>& args) {
        require_args(args, 3, 3);
        InternalAuthMode mode;
        if (args[0] == "encrypt" || args[0] == "0") mode = InternalAuthMode::Encrypt;
        else if (args[0] == "decrypt" || args[0] == "1") mode = InternalAuthMode::Decrypt;
        else if (args[0] == "mac" || args[0] == "2") mode = InternalAuthMode::Mac;
        else throw UsageError("internal mode must be encrypt, decrypt or mac");
        uint8_t key_id = parse_hex_u8(args[1], "key id");
        Bytes data = parse_hex_bytes(args[2], "data");
        auto r = internal_authenticate(card_, mode, key_id, data);
        print_sw(r);
        if (!r.data.empty()) print_bytes("result", r.result);
        return r.ok();
    }

    // ------------------------------------------------------------- files

    bool cmd_select(const std::vector<std::string>& args) {
        require_args(args, 1, 2);
        SelectResponse r;
        if (args[0] == "mf") {
            if (args.size() != 1) throw UsageError("select mf 不带参数");
            r = select_mf(card_);
        } else if (args[0] == "fid") {
            if (args.size() != 2) throw UsageError("select fid <FID>");
            r = select_file_id(card_, parse_fid(args[1]));
        } else if (args[0] == "name") {
            if (args.size() != 2) throw UsageError("select name <ASCII>");
            Bytes name = string_to_bytes(args[1]);
            r = select_by_name(card_, name);
        } else if (args[0] == "namehex") {
            if (args.size() != 2) throw UsageError("select namehex <hex>");
            r = select_by_name(card_, parse_hex_bytes(args[1], "DF name"));
        } else {
            throw UsageError("select 子命令必须是 fid/name/namehex/mf");
        }
        print_sw(r);
        if (r.ok() || r.warning()) {
            std::cout << "type=" << (r.has_fci ? "DF" : "EF") << "\n";
            if (!r.df_name.empty()) {
                std::cout << "name_hex=" << to_hex(r.df_name) << "\n";
                if (printable_ascii(r.df_name))
                    std::cout << "name=" << bytes_to_string(r.df_name) << "\n";
            }
            if (r.dir_sfi.has_value())
                std::cout << "dir_sfi=" << static_cast<unsigned>(*r.dir_sfi) << "\n";
            if (!r.fci.empty()) std::cout << "fci=" << to_hex(r.fci) << "\n";
        }
        return r.ok() || r.warning();
    }

    bool cmd_read(const std::vector<std::string>& args) {
        require_args(args, 2, 3);
        uint16_t offset = parse_u16(args[0], "offset");
        uint8_t le = parse_u8(args[1], "length");
        std::optional<uint8_t> sfi;
        if (args.size() > 2) sfi = parse_u8(args[2], "short file id");
        auto r = read_binary(card_, offset, le, sfi, protection());
        print_sw(r);
        if (r.ok() || r.warning()) {
            print_bytes("value", r.value);
            std::cout << "length=" << r.value.size() << "\n";
            if (!r.mac.empty()) print_bytes("mac", r.mac);
        }
        return r.ok() || r.warning();
    }

    bool cmd_write(const std::vector<std::string>& args) {
        require_args(args, 2, 3);
        uint16_t offset = parse_u16(args[0], "offset");
        Bytes data = parse_hex_bytes(args[1], "data");
        std::optional<uint8_t> sfi;
        if (args.size() > 2) sfi = parse_u8(args[2], "short file id");
        auto r = update_binary(card_, offset, data, sfi, protection());
        print_sw(r);
        return r.ok();
    }

    bool cmd_readrecord(const std::vector<std::string>& args) {
        require_args(args, 1, 4);
        uint8_t p1 = parse_hex_u8(args[0], "P1");
        uint8_t sfi = 0;
        RecordReadMode mode = RecordReadMode::ByRecordNumber;
        uint8_t le = 0;
        size_t idx = 1;
        // Fixed unambiguous order: [p1] [tag|record] [le] [short-fid]
        if (idx < args.size() && (args[idx] == "tag" || args[idx] == "record")) {
            mode = args[idx] == "tag" ? RecordReadMode::ByTag : RecordReadMode::ByRecordNumber;
            ++idx;
        }
        if (idx < args.size()) {
            le = parse_u8(args[idx], "Le");
            ++idx;
        }
        if (idx < args.size()) {
            sfi = parse_u8(args[idx], "short file id");
            ++idx;
        }
        if (idx < args.size()) throw UsageError("参数过多");
        auto r = read_record(card_, p1, sfi, mode, le, protection());
        print_sw(r);
        if (r.ok() || r.warning()) {
            print_bytes("record", r.record);
            std::cout << "length=" << r.record.size() << "\n";
            if (!r.mac.empty()) print_bytes("mac", r.mac);
        }
        return r.ok() || r.warning();
    }

    bool cmd_updaterecord(const std::vector<std::string>& args) {
        if (args.size() < 2 || args.size() > 4) throw UsageError("参数数量错误");
        uint8_t p1 = parse_hex_u8(args[0], "P1");
        uint8_t sfi = 0;
        RecordSearchMode mode = RecordSearchMode::RecordNumber;
        size_t idx = 1;
        if (idx + 1 < args.size()) {
            // Could be [sfi] [mode] <data>.
            std::string a = args[idx];
            bool is_mode = (a == "first" || a == "last" || a == "next" ||
                            a == "previous" || a == "prev" || a == "record");
            if (!is_mode) {
                sfi = parse_u8(a, "short file id");
                ++idx;
            }
        }
        if (idx + 1 < args.size()) {
            mode = parse_search_mode(args[idx]);
            ++idx;
        } else if (idx < args.size()) {
            std::string a = args[idx];
            if (a == "first" || a == "last" || a == "next" || a == "previous" ||
                a == "prev" || a == "record") {
                mode = parse_search_mode(a);
                ++idx;
            }
        }
        if (idx >= args.size()) throw UsageError("missing record data");
        Bytes data = parse_hex_bytes(args[idx], "record data");
        auto r = update_record(card_, p1, sfi, mode, data, protection());
        print_sw(r);
        return r.ok();
    }

    bool cmd_appendrecord(const std::vector<std::string>& args) {
        require_args(args, 1, 2);
        Bytes data = parse_hex_bytes(args[0], "record data");
        uint8_t sfi = args.size() > 1 ? parse_u8(args[1], "short file id") : 0;
        auto r = append_record(card_, data, sfi, protection());
        print_sw(r);
        return r.ok();
    }

    bool cmd_verifypin(const std::vector<std::string>& args) {
        require_args(args, 2, 2);
        uint8_t key_id = parse_hex_u8(args[0], "key id");
        Bytes pin = parse_pin(args[1]);
        auto r = verify_pin(card_, key_id, pin, protection());
        print_sw(r);
        if (r.verify_failed()) {
            std::cout << "remaining_tries=" << r.remaining_tries() << "\n";
        }
        return r.ok();
    }

    bool cmd_erase(const std::vector<std::string>& args) {
        require_args(args, 0, 0);
        auto r = erase_df(card_);
        print_sw(r);
        return r.ok();
    }

    bool cmd_writekey(const std::vector<std::string>& args) {
        if (args.empty()) throw UsageError("missing writekey subcommand");
        if (args[0] == "raw") {
            require_args(args, 4, 4);
            uint8_t p1 = parse_hex_u8(args[1], "P1");
            uint8_t key_id = parse_hex_u8(args[2], "key id");
            Bytes data = parse_hex_bytes(args[3], "key data");
            auto r = write_key(card_, false, p1, key_id, data, protection());
            print_sw(r);
            return r.ok();
        }
        bool add = args[0] == "add";
        bool upd = args[0] == "update";
        if (!add && !upd) throw UsageError("writekey 子命令必须是 add/update/raw");
        if (args.size() < 4 || args.size() > 8) throw UsageError("参数数量错误");
        uint8_t key_id = parse_hex_u8(args[1], "key id");
        uint8_t key_type = parse_hex_u8(args[2], "key type");
        Bytes key = parse_hex_bytes(args[3], "key");
        KeyRecord rec;
        rec.type = key_type;
        rec.key = key;
        if (args.size() > 4) rec.usage_rights = parse_hex_u8(args[4], "usage rights");
        if (args.size() > 5) rec.change_rights = parse_hex_u8(args[5], "change rights");
        if (is_version_algorithm_key_type(key_type)) {
            if (args.size() > 6) rec.key_version = parse_hex_u8(args[6], "key version");
            if (args.size() > 7) rec.algorithm_id = parse_hex_u8(args[7], "algorithm id");
        } else {
            if (args.size() > 6) rec.next_state = parse_hex_u8(args[6], "next state");
            if (args.size() > 7) rec.error_counter = parse_hex_u8(args[7], "error counter");
        }
        auto r = add ? add_key(card_, key_id, rec, protection())
                     : update_key(card_, key_id, rec, protection());
        print_sw(r);
        return r.ok();
    }

    bool cmd_createdf(const std::vector<std::string>& args) {
        require_args(args, 3, 7);
        uint16_t fid = parse_fid(args[0]);
        uint16_t space = parse_u16(args[1], "space");
        Bytes name;
        if (args[2].rfind("hex:", 0) == 0) name = parse_hex_bytes(args[2].substr(4), "DF name");
        else name = string_to_bytes(args[2]);
        uint8_t create_perm = args.size() > 3 ? parse_hex_u8(args[3], "create perm") : 0xFF;
        uint8_t erase_perm = args.size() > 4 ? parse_hex_u8(args[4], "erase perm") : 0xFF;
        uint8_t app_fid = args.size() > 5 ? parse_hex_u8(args[5], "app fid") : 0x00;
        uint8_t flags = args.size() > 6 ? parse_hex_u8(args[6], "protection flags") : 0x00;
        auto r = create_df(card_, fid, space, create_perm, erase_perm, app_fid, name, flags);
        print_sw(r);
        return r.ok();
    }

    bool cmd_createbin(const std::vector<std::string>& args) {
        require_args(args, 2, 5);
        uint16_t fid = parse_fid(args[0]);
        uint16_t space = parse_u16(args[1], "space");
        uint8_t read_perm = args.size() > 2 ? parse_hex_u8(args[2], "read perm") : 0xFF;
        uint8_t write_perm = args.size() > 3 ? parse_hex_u8(args[3], "write perm") : 0xFF;
        uint8_t flags = args.size() > 4 ? parse_hex_u8(args[4], "protection flags") : 0x00;
        auto r = create_binary_file(card_, fid, space, read_perm, write_perm, flags);
        print_sw(r);
        return r.ok();
    }

    bool cmd_createrec(const std::vector<std::string>& args) {
        require_args(args, 4, 7);
        uint16_t fid = parse_fid(args[0]);
        FileType type;
        if (args[1] == "fixed") type = FileType::FixedRecord;
        else if (args[1] == "var" || args[1] == "variable") type = FileType::VariableRecord;
        else if (args[1] == "cyclic") type = FileType::CyclicRecord;
        else throw UsageError("record type must be fixed/var/cyclic");
        uint8_t count = parse_u8(args[2], "record count");
        uint8_t length = parse_u8(args[3], "record length");
        uint8_t read_perm = args.size() > 4 ? parse_hex_u8(args[4], "read perm") : 0xFF;
        uint8_t write_perm = args.size() > 5 ? parse_hex_u8(args[5], "write perm") : 0xFF;
        uint8_t flags = args.size() > 6 ? parse_hex_u8(args[6], "protection flags") : 0x00;
        auto r = create_record_file(card_, fid, type, count, length, read_perm, write_perm, flags);
        print_sw(r);
        return r.ok();
    }

    bool cmd_createwallet(const std::vector<std::string>& args) {
        require_args(args, 1, 3);
        uint16_t fid = parse_fid(args[0]);
        uint8_t usage = args.size() > 1 ? parse_hex_u8(args[1], "usage perm") : 0x00;
        uint8_t sfi = args.size() > 2 ? parse_hex_u8(args[2], "txn record sfi") : 0x01;
        auto r = create_wallet_file(card_, fid, usage, sfi);
        print_sw(r);
        return r.ok();
    }

    bool cmd_createkeyfile(const std::vector<std::string>& args) {
        require_args(args, 3, 4);
        uint16_t fid = parse_fid(args[0]);
        uint16_t space = parse_u16(args[1], "space");
        uint8_t sfi = parse_hex_u8(args[2], "df short id");
        uint8_t add_perm = args.size() > 3 ? parse_hex_u8(args[3], "add perm") : 0xFF;
        auto r = create_key_file(card_, fid, space, sfi, add_perm);
        print_sw(r);
        return r.ok();
    }

    // --------------------------------------------------- card/application

    bool cmd_cardblock(const std::vector<std::string>& args) {
        require_args(args, 2, 2);
        if (args[0] != "auto") throw UsageError("cardblock 需要 auto <line-key-hex>");
        Bytes key = parse_hex_bytes(args[1], "line key");
        auto ch = get_challenge(card_, 0x04);
        if (!ch.ok()) { print_sw(ch); return false; }
        auto r = card_block_auto(card_, key, ch.random);
        print_sw(r);
        return r.ok();
    }

    bool cmd_appblock(const std::vector<std::string>& args) {
        require_args(args, 2, 3);
        if (args[0] != "auto") throw UsageError("appblock 需要 auto <line-key-hex> [permanent]");
        Bytes key = parse_hex_bytes(args[1], "line key");
        bool permanent = args.size() > 2 && (args[2] == "1" || args[2] == "permanent" ||
                                             args[2] == "true");
        auto ch = get_challenge(card_, 0x04);
        if (!ch.ok()) { print_sw(ch); return false; }
        auto r = application_block_auto(card_, permanent, key, ch.random);
        print_sw(r);
        return r.ok();
    }

    bool cmd_appunblock(const std::vector<std::string>& args) {
        require_args(args, 2, 2);
        if (args[0] != "auto") throw UsageError("appunblock 需要 auto <line-key-hex>");
        Bytes key = parse_hex_bytes(args[1], "line key");
        auto ch = get_challenge(card_, 0x04);
        if (!ch.ok()) { print_sw(ch); return false; }
        auto r = application_unblock_auto(card_, key, ch.random);
        print_sw(r);
        return r.ok();
    }

    bool cmd_pinunblock(const std::vector<std::string>& args) {
        require_args(args, 3, 4);
        if (args[0] != "auto") throw UsageError("pinunblock 需要 auto <key-id> <new-pin> <line-key>");
        uint8_t key_id = parse_hex_u8(args[1], "key id");
        Bytes new_pin = parse_pin(args[2]);
        if (args.size() != 4) throw UsageError("缺少线路保护密钥");
        Bytes key = parse_hex_bytes(args[3], "line key");
        auto ch = get_challenge(card_, 0x04);
        if (!ch.ok()) { print_sw(ch); return false; }
        auto r = pin_unblock_auto(card_, key_id, new_pin, key, ch.random);
        print_sw(r);
        return r.ok();
    }

    bool cmd_reloadpin(const std::vector<std::string>& args) {
        require_args(args, 3, 3);
        uint8_t key_id = parse_hex_u8(args[0], "key id");
        Bytes pin = parse_pin(args[1]);
        Bytes reload_key = parse_hex_bytes(args[2], "reload key");
        auto r = reload_pin_auto(card_, key_id, pin, reload_key);
        print_sw(r);
        return r.ok();
    }

    bool cmd_changepin(const std::vector<std::string>& args) {
        require_args(args, 3, 3);
        uint8_t key_id = parse_hex_u8(args[0], "key id");
        Bytes old_pin = parse_pin(args[1]);
        Bytes new_pin = parse_pin(args[2]);
        auto r = change_pin(card_, key_id, old_pin, new_pin, protection());
        print_sw(r);
        return r.ok();
    }

    // -------------------------------------------------------- transactions

    void print_load_like(uint32_t old_balance, uint16_t seq, uint32_t overdraft,
                         uint8_t key_version, uint8_t algorithm, const Bytes& random,
                         const Bytes& mac1) {
        std::cout << "old_balance=" << old_balance << "\n";
        std::cout << "seq=" << seq << "\n";
        if (overdraft != 0 || true) std::cout << "overdraft=" << overdraft << "\n";
        std::cout << "key_version=" << static_cast<unsigned>(key_version) << "\n";
        std::cout << "algorithm=" << static_cast<unsigned>(algorithm) << "\n";
        print_bytes("random", random);
        if (!mac1.empty()) print_bytes("mac1", mac1);
    }

    bool cmd_load(const std::vector<std::string>& args_in) {
        std::vector<std::string> args = args_in;
        uint8_t pin_key_id = 0;
        Bytes pin;
        bool has_pin = take_pin_option(args, pin_key_id, pin);
        require_args(args, 5, 7);
        LoadTransactionRequest req;
        req.wallet = parse_wallet(args[0]);
        req.key_id = parse_hex_u8(args[1], "key id");
        req.key = parse_hex_bytes(args[2], "key");
        req.amount = parse_u32(args[3], "amount");
        req.terminal_id = parse_hex_bytes(args[4], "terminal id");
        if (req.terminal_id.size() != 6) throw UsageError("terminal id must be 6 bytes");
        req.host_date = parse_date_arg(args.size() > 5 ? args[5] : "-");
        req.host_time = parse_time_arg(args.size() > 6 ? args[6] : "-");
        apply_pin_option(req, has_pin, pin_key_id, pin);
        auto res = perform_load_transaction(card_, req);
        print_load_like(res.init.old_balance, res.init.online_txn_seq, 0,
                        res.init.key_version, res.init.algorithm_id, res.init.random,
                        res.init.mac1);
        if (!res.process_key.empty()) print_bytes("process_key", res.process_key);
        print_bytes("mac1", res.calculated_mac1);
        std::cout << "mac1_verified=" << (res.mac1_verified ? "true" : "false") << "\n";
        if (!res.mac2.empty()) print_bytes("mac2", res.mac2);
        if (!res.credit.tac.empty()) print_bytes("tac", res.credit.tac);
        std::cout << "credit_sw=" << sw_hex(res.credit.sw()) << "\n";
        std::cout << "success=" << (res.success ? "true" : "false") << "\n";
        if (!res.error.empty()) std::cout << "error=" << res.error << "\n";
        if (!res.success && hint_enabled &&
            (res.init.sw() == 0x6982 || res.init.sw() == 0x6985)) {
            std::cout << "提示: ED/EP 交易前通常需要验证 PIN（verifypin，或加 --pin <pin-key-id> <pin>）；"
                         "并确认已选择应用、钱包/交易明细文件及圈存密钥正确。\n";
        }
        return res.success;
    }

    bool cmd_purchase(const std::vector<std::string>& args_in) {
        std::vector<std::string> args = args_in;
        uint8_t pin_key_id = 0;
        Bytes pin;
        bool has_pin = take_pin_option(args, pin_key_id, pin);
        require_args(args, 6, 8);
        PurchaseTransactionRequest req;
        req.wallet = parse_wallet(args[0]);
        req.key_id = parse_hex_u8(args[1], "key id");
        req.key = parse_hex_bytes(args[2], "key");
        req.amount = parse_u32(args[3], "amount");
        req.terminal_id = parse_hex_bytes(args[4], "terminal id");
        if (req.terminal_id.size() != 6) throw UsageError("terminal id must be 6 bytes");
        req.terminal_txn_seq = parse_u32(args[5], "terminal txn seq");
        req.terminal_date = parse_date_arg(args.size() > 6 ? args[6] : "-");
        req.terminal_time = parse_time_arg(args.size() > 7 ? args[7] : "-");
        apply_pin_option(req, has_pin, pin_key_id, pin);
        auto res = perform_purchase_transaction(card_, req);
        print_load_like(res.init.old_balance, res.init.offline_txn_seq,
                        res.init.overdraft_limit, res.init.key_version, res.init.algorithm_id,
                        res.init.random, {});
        if (!res.process_key.empty()) print_bytes("process_key", res.process_key);
        print_bytes("mac1", res.mac1);
        if (!res.debit.tac.empty()) print_bytes("tac", res.debit.tac);
        if (!res.debit.mac2.empty()) print_bytes("card_mac2", res.debit.mac2);
        print_bytes("mac2", res.calculated_mac2);
        std::cout << "mac2_verified=" << (res.mac2_verified ? "true" : "false") << "\n";
        std::cout << "debit_sw=" << sw_hex(res.debit.sw()) << "\n";
        std::cout << "success=" << (res.success ? "true" : "false") << "\n";
        if (!res.error.empty()) std::cout << "error=" << res.error << "\n";
        return res.success;
    }

    bool cmd_capp(const std::vector<std::string>& args_in) {
        std::vector<std::string> args = args_in;
        uint8_t pin_key_id = 0;
        Bytes pin;
        bool has_pin = take_pin_option(args, pin_key_id, pin);
        if (args.size() < 5) throw UsageError("参数过少");
        CappPurchaseTransactionRequest req;
        req.key_id = parse_hex_u8(args[0], "key id");
        req.key = parse_hex_bytes(args[1], "key");
        req.amount = parse_u32(args[2], "amount");
        req.terminal_id = parse_hex_bytes(args[3], "terminal id");
        if (req.terminal_id.size() != 6) throw UsageError("terminal id must be 6 bytes");
        req.terminal_txn_seq = parse_u32(args[4], "terminal txn seq");
        bool has_cache_spec_at_5 = args.size() > 5 &&
            (args[5].rfind("r:", 0) == 0 || args[5].find(':') != std::string::npos);
        size_t next = 7;
        if (!has_cache_spec_at_5) {
            req.terminal_date = parse_date_arg(args.size() > 5 ? args[5] : "-");
            req.terminal_time = parse_time_arg(args.size() > 6 ? args[6] : "-");
        } else {
            req.terminal_date = parse_date_arg("-");
            req.terminal_time = parse_time_arg("-");
            next = 5;
        }
        for (size_t i = next; i < args.size(); ++i) {
            // Format: [r:]p1:sfi:data-hex
            std::string spec = args[i];
            CappCacheUpdate up;
            bool by_record = false;
            if (spec.rfind("r:", 0) == 0) {
                by_record = true;
                spec = spec.substr(2);
            }
            size_t c1 = spec.find(':');
            size_t c2 = c1 == std::string::npos ? std::string::npos : spec.find(':', c1 + 1);
            if (c1 == std::string::npos || c2 == std::string::npos) {
                throw UsageError("CAPP cache update format: [r:]p1:sfi:data-hex");
            }
            up.p1 = parse_hex_u8(spec.substr(0, c1), "cache p1");
            up.short_file_id = parse_u8(spec.substr(c1 + 1, c2 - c1 - 1), "cache sfi");
            up.mode = by_record ? CappRecordMode::ByRecordNumber
                                : CappRecordMode::FirstByIdentifier;
            up.data = parse_hex_bytes(spec.substr(c2 + 1), "cache data");
            req.cache_updates.push_back(std::move(up));
        }
        apply_pin_option(req, has_pin, pin_key_id, pin);
        auto res = perform_capp_purchase_transaction(card_, req);
        print_load_like(res.init.old_balance, res.init.offline_txn_seq,
                        res.init.overdraft_limit, res.init.key_version, res.init.algorithm_id,
                        res.init.random, {});
        if (!res.process_key.empty()) print_bytes("process_key", res.process_key);
        for (size_t i = 0; i < res.cache_responses.size(); ++i) {
            std::cout << "cache_update[" << i << "]_sw=" << sw_hex(res.cache_responses[i].sw())
                      << "\n";
        }
        print_bytes("mac1", res.mac1);
        if (!res.debit.tac.empty()) print_bytes("tac", res.debit.tac);
        if (!res.debit.mac2.empty()) print_bytes("card_mac2", res.debit.mac2);
        print_bytes("mac2", res.calculated_mac2);
        std::cout << "mac2_verified=" << (res.mac2_verified ? "true" : "false") << "\n";
        std::cout << "debit_sw=" << sw_hex(res.debit.sw()) << "\n";
        std::cout << "success=" << (res.success ? "true" : "false") << "\n";
        if (!res.error.empty()) std::cout << "error=" << res.error << "\n";
        return res.success;
    }

    bool cmd_unload(const std::vector<std::string>& args_in) {
        std::vector<std::string> args = args_in;
        uint8_t pin_key_id = 0;
        Bytes pin;
        bool has_pin = take_pin_option(args, pin_key_id, pin);
        require_args(args, 5, 7);
        UnloadTransactionRequest req;
        req.wallet = parse_wallet(args[0]);
        req.key_id = parse_hex_u8(args[1], "key id");
        req.key = parse_hex_bytes(args[2], "key");
        req.amount = parse_u32(args[3], "amount");
        req.terminal_id = parse_hex_bytes(args[4], "terminal id");
        if (req.terminal_id.size() != 6) throw UsageError("terminal id must be 6 bytes");
        req.host_date = parse_date_arg(args.size() > 5 ? args[5] : "-");
        req.host_time = parse_time_arg(args.size() > 6 ? args[6] : "-");
        apply_pin_option(req, has_pin, pin_key_id, pin);
        auto res = perform_unload_transaction(card_, req);
        print_load_like(res.init.old_balance, res.init.online_txn_seq, 0,
                        res.init.key_version, res.init.algorithm_id, res.init.random,
                        res.init.mac1);
        if (!res.process_key.empty()) print_bytes("process_key", res.process_key);
        print_bytes("mac1", res.calculated_mac1);
        std::cout << "mac1_verified=" << (res.mac1_verified ? "true" : "false") << "\n";
        if (!res.mac2.empty()) print_bytes("mac2", res.mac2);
        if (!res.credit.mac3.empty()) print_bytes("card_mac3", res.credit.mac3);
        print_bytes("mac3", res.calculated_mac3);
        std::cout << "mac3_verified=" << (res.mac3_verified ? "true" : "false") << "\n";
        std::cout << "credit_sw=" << sw_hex(res.credit.sw()) << "\n";
        std::cout << "success=" << (res.success ? "true" : "false") << "\n";
        if (!res.error.empty()) std::cout << "error=" << res.error << "\n";
        return res.success;
    }

    bool cmd_cash(const std::vector<std::string>& args_in) {
        std::vector<std::string> args = args_in;
        uint8_t pin_key_id = 0;
        Bytes pin;
        bool has_pin = take_pin_option(args, pin_key_id, pin);
        require_args(args, 5, 7);
        CashWithdrawTransactionRequest req;
        req.key_id = parse_hex_u8(args[0], "key id");
        req.key = parse_hex_bytes(args[1], "key");
        req.amount = parse_u32(args[2], "amount");
        req.terminal_id = parse_hex_bytes(args[3], "terminal id");
        if (req.terminal_id.size() != 6) throw UsageError("terminal id must be 6 bytes");
        req.terminal_txn_seq = parse_u32(args[4], "terminal txn seq");
        req.terminal_date = parse_date_arg(args.size() > 5 ? args[5] : "-");
        req.terminal_time = parse_time_arg(args.size() > 6 ? args[6] : "-");
        apply_pin_option(req, has_pin, pin_key_id, pin);
        auto res = perform_cash_withdraw_transaction(card_, req);
        print_load_like(res.init.old_balance, res.init.offline_txn_seq,
                        res.init.overdraft_limit, res.init.key_version, res.init.algorithm_id,
                        res.init.random, {});
        if (!res.process_key.empty()) print_bytes("process_key", res.process_key);
        print_bytes("mac1", res.mac1);
        if (!res.debit.tac.empty()) print_bytes("tac", res.debit.tac);
        if (!res.debit.mac2.empty()) print_bytes("card_mac2", res.debit.mac2);
        print_bytes("mac2", res.calculated_mac2);
        std::cout << "mac2_verified=" << (res.mac2_verified ? "true" : "false") << "\n";
        std::cout << "debit_sw=" << sw_hex(res.debit.sw()) << "\n";
        std::cout << "success=" << (res.success ? "true" : "false") << "\n";
        if (!res.error.empty()) std::cout << "error=" << res.error << "\n";
        return res.success;
    }

    bool cmd_updoverdraw(const std::vector<std::string>& args_in) {
        std::vector<std::string> args = args_in;
        uint8_t pin_key_id = 0;
        Bytes pin;
        bool has_pin = take_pin_option(args, pin_key_id, pin);
        require_args(args, 4, 6);
        UpdateOverdrawTransactionRequest req;
        req.key_id = parse_hex_u8(args[0], "key id");
        req.key = parse_hex_bytes(args[1], "key");
        req.new_overdraft_limit = parse_u32(args[2], "new overdraft limit");
        req.terminal_id = parse_hex_bytes(args[3], "terminal id");
        if (req.terminal_id.size() != 6) throw UsageError("terminal id must be 6 bytes");
        req.host_date = parse_date_arg(args.size() > 4 ? args[4] : "-");
        req.host_time = parse_time_arg(args.size() > 5 ? args[5] : "-");
        apply_pin_option(req, has_pin, pin_key_id, pin);
        auto res = perform_update_overdraw_transaction(card_, req);
        print_load_like(res.init.old_balance, res.init.online_txn_seq,
                        res.init.old_overdraft_limit, res.init.key_version,
                        res.init.algorithm_id, res.init.random, res.init.mac1);
        if (!res.process_key.empty()) print_bytes("process_key", res.process_key);
        print_bytes("mac1", res.calculated_mac1);
        std::cout << "mac1_verified=" << (res.mac1_verified ? "true" : "false") << "\n";
        if (!res.mac2.empty()) print_bytes("mac2", res.mac2);
        if (!res.update.tac.empty()) print_bytes("tac", res.update.tac);
        std::cout << "update_sw=" << sw_hex(res.update.sw()) << "\n";
        std::cout << "success=" << (res.success ? "true" : "false") << "\n";
        if (!res.error.empty()) std::cout << "error=" << res.error << "\n";
        return res.success;
    }

    bool cmd_greylock(const std::vector<std::string>& args_in) {
        std::vector<std::string> args = args_in;
        uint8_t pin_key_id = 0;
        Bytes pin;
        bool has_pin = take_pin_option(args, pin_key_id, pin);
        require_args(args, 6, 8);
        GreyLockTransactionRequest req;
        req.wallet = parse_wallet(args[0]);
        req.key_id = parse_hex_u8(args[1], "key id");
        req.grey_key = parse_hex_bytes(args[2], "grey key");
        req.terminal_id = parse_hex_bytes(args[3], "terminal id");
        if (req.terminal_id.size() != 6) throw UsageError("terminal id must be 6 bytes");
        req.terminal_txn_seq = parse_u32(args[4], "terminal txn seq");
        req.terminal_random = parse_hex_bytes(args[5], "terminal random");
        if (req.terminal_random.size() != 4) throw UsageError("terminal random must be 4 bytes");
        req.date = parse_date_arg(args.size() > 6 ? args[6] : "-");
        req.time = parse_time_arg(args.size() > 7 ? args[7] : "-");
        apply_pin_option(req, has_pin, pin_key_id, pin);
        auto res = perform_grey_lock_transaction(card_, req);
        print_load_like(res.init.old_balance, res.init.online_txn_seq,
                        res.init.overdraft_limit, res.init.key_version, res.init.algorithm_id,
                        res.init.random, {});
        if (!res.temp_key.empty()) print_bytes("temp_key", res.temp_key);
        if (!res.process_key.empty()) print_bytes("process_key", res.process_key);
        print_bytes("mac1", res.mac1);
        if (!res.lock.gtac.empty()) print_bytes("gtac", res.lock.gtac);
        if (!res.lock.mac2.empty()) print_bytes("card_mac2", res.lock.mac2);
        std::cout << "lock_sw=" << sw_hex(res.lock.sw()) << "\n";
        std::cout << "success=" << (res.success ? "true" : "false") << "\n";
        if (!res.error.empty()) std::cout << "error=" << res.error << "\n";
        if (res.success) {
            last_grey_lock_.result = res;
            last_grey_lock_.wallet = req.wallet;
        }
        return res.success;
    }

    bool cmd_debitunlock(const std::vector<std::string>& args) {
        require_args(args, 4, 6);
        DebitForUnlockRequest req;
        req.amount = parse_u32(args[0], "amount");
        req.offline_txn_seq = parse_u16(args[1], "offline txn seq");
        req.terminal_id = parse_hex_bytes(args[2], "terminal id");
        if (req.terminal_id.size() != 6) throw UsageError("terminal id must be 6 bytes");
        req.terminal_txn_seq = parse_u32(args[3], "terminal txn seq");
        req.date = parse_date_arg(args.size() > 4 ? args[4] : "-");
        req.time = parse_time_arg(args.size() > 5 ? args[5] : "-");
        auto res = perform_debit_for_unlock(card_, last_grey_lock_.result,
                                            last_grey_lock_.wallet, req);
        if (!res.debit.ok() && res.error.empty() == false) {
            std::cout << "error=" << res.error << "\n";
        }
        print_bytes("gmac", res.gmac);
        if (!res.debit.tac.empty()) print_bytes("tac", res.debit.tac);
        std::cout << "debit_sw=" << sw_hex(res.debit.sw()) << "\n";
        std::cout << "success=" << (res.success ? "true" : "false") << "\n";
        if (!res.error.empty()) std::cout << "error=" << res.error << "\n";
        return res.success;
    }

    bool cmd_greyunlock(const std::vector<std::string>& args) {
        require_args(args, 5, 7);
        WalletType wallet = parse_wallet(args[0]);
        uint8_t key_id = parse_hex_u8(args[1], "key id");
        Bytes terminal = parse_hex_bytes(args[2], "terminal id");
        if (terminal.size() != 6) throw UsageError("terminal id must be 6 bytes");
        uint32_t amount = parse_u32(args[3], "amount");
        Bytes mac2 = parse_hex_bytes(args[4], "MAC2");
        Bytes date = parse_date_arg(args.size() > 5 ? args[5] : "-");
        Bytes time = parse_time_arg(args.size() > 6 ? args[6] : "-");
        auto init = initialize_for_grey_unlock(card_, wallet, key_id, terminal);
        print_sw(init);
        if (!init.ok()) return false;
        std::cout << "balance=" << init.balance << "\n"
                  << "offline_seq=" << init.offline_txn_seq << "\n"
                  << "online_seq=" << init.online_txn_seq << "\n";
        print_bytes("random", init.random);
        print_bytes("mac1", init.mac1);
        auto r = grey_unlock(card_, amount, date, time, mac2);
        print_sw(r);
        if (!r.gtac.empty()) print_bytes("gtac", r.gtac);
        if (!r.mac2.empty()) print_bytes("card_mac2", r.mac2);
        return r.ok();
    }

    bool cmd_balance(const std::vector<std::string>& args) {
        require_args(args, 0, 1);
        WalletType w = args.empty() ? WalletType::ED : parse_wallet(args[0]);
        auto r = get_balance(card_, w);
        print_sw(r);
        if (r.ok() && r.parsed) {
            std::cout << "balance=" << r.balance << "\n";
            print_bytes("balance_bytes", r.balance_bytes);
        }
        return r.ok();
    }

    bool cmd_getprove(const std::vector<std::string>& args) {
        require_args(args, 2, 2);
        uint8_t type = parse_hex_u8(args[0], "txn type");
        uint16_t seq = parse_u16(args[1], "txn seq");
        auto r = get_transaction_prove(card_, type, seq);
        print_sw(r);
        if (r.ok()) {
            print_bytes("mac", r.mac);
            print_bytes("tac", r.tac);
        }
        return r.ok();
    }

    bool cmd_initload(const std::vector<std::string>& args_in) {
        std::vector<std::string> args = args_in;
        uint8_t pin_key_id = 0;
        Bytes pin;
        bool has_pin = take_pin_option(args, pin_key_id, pin);
        require_args(args, 4, 4);
        if (has_pin) {
            auto vr = verify_pin(card_, pin_key_id, pin, protection());
            print_sw(vr);
            if (!vr.ok()) return false;
        }
        auto r = initialize_for_load(card_, parse_wallet(args[0]), parse_hex_u8(args[1], "key id"),
                                     parse_u32(args[2], "amount"),
                                     parse_hex_bytes(args[3], "terminal id"));
        print_sw(r);
        if (r.ok()) print_load_like(r.old_balance, r.online_txn_seq, 0, r.key_version,
                                    r.algorithm_id, r.random, r.mac1);
        if (!r.ok() && hint_enabled && (r.sw() == 0x6982 || r.sw() == 0x6985)) {
            std::cout << "提示: ED/EP 交易前通常需要验证 PIN（verifypin，或加 --pin <pin-key-id> <pin>）；"
                         "并确认已选择应用、钱包/交易明细文件及圈存密钥正确。\n";
        }
        return r.ok();
    }

    bool cmd_creditload(const std::vector<std::string>& args) {
        require_args(args, 3, 3);
        auto r = credit_for_load(card_, parse_date_arg(args[0]), parse_time_arg(args[1]),
                                 parse_hex_bytes(args[2], "MAC2"));
        print_sw(r);
        if (!r.tac.empty()) print_bytes("tac", r.tac);
        return r.ok();
    }

    bool cmd_initpurchase(const std::vector<std::string>& args) {
        require_args(args, 4, 4);
        auto r = initialize_for_purchase(card_, parse_wallet(args[0]),
                                         parse_hex_u8(args[1], "key id"),
                                         parse_u32(args[2], "amount"),
                                         parse_hex_bytes(args[3], "terminal id"));
        print_sw(r);
        if (r.ok()) print_load_like(r.old_balance, r.offline_txn_seq, r.overdraft_limit,
                                    r.key_version, r.algorithm_id, r.random, {});
        return r.ok();
    }

    bool cmd_debit(const std::vector<std::string>& args) {
        require_args(args, 4, 4);
        auto r = debit_for_purchase(card_, parse_u32(args[0], "txn seq"),
                                    parse_date_arg(args[1]), parse_time_arg(args[2]),
                                    parse_hex_bytes(args[3], "MAC1"));
        print_sw(r);
        if (!r.tac.empty()) print_bytes("tac", r.tac);
        if (!r.mac2.empty()) print_bytes("mac2", r.mac2);
        return r.ok();
    }

    bool cmd_initcapp(const std::vector<std::string>& args) {
        require_args(args, 3, 3);
        auto r = initialize_for_capp_purchase(card_, parse_hex_u8(args[0], "key id"),
                                              parse_u32(args[1], "amount"),
                                              parse_hex_bytes(args[2], "terminal id"));
        print_sw(r);
        if (r.ok()) print_load_like(r.old_balance, r.offline_txn_seq, r.overdraft_limit,
                                    r.key_version, r.algorithm_id, r.random, {});
        return r.ok();
    }

    bool cmd_initunload(const std::vector<std::string>& args) {
        require_args(args, 4, 4);
        auto r = initialize_for_unload(card_, parse_hex_u8(args[1], "key id"),
                                       parse_u32(args[2], "amount"),
                                       parse_hex_bytes(args[3], "terminal id"),
                                       parse_wallet(args[0]));
        print_sw(r);
        if (r.ok()) print_load_like(r.old_balance, r.online_txn_seq, 0, r.key_version,
                                    r.algorithm_id, r.random, r.mac1);
        return r.ok();
    }

    bool cmd_creditunload(const std::vector<std::string>& args) {
        require_args(args, 3, 3);
        auto r = credit_for_unload(card_, parse_date_arg(args[0]), parse_time_arg(args[1]),
                                   parse_hex_bytes(args[2], "MAC2"));
        print_sw(r);
        if (!r.mac3.empty()) print_bytes("mac3", r.mac3);
        return r.ok();
    }

    bool cmd_initcash(const std::vector<std::string>& args) {
        require_args(args, 3, 3);
        auto r = initialize_for_cash_withdraw(card_, parse_hex_u8(args[0], "key id"),
                                              parse_u32(args[1], "amount"),
                                              parse_hex_bytes(args[2], "terminal id"));
        print_sw(r);
        if (r.ok()) print_load_like(r.old_balance, r.offline_txn_seq, r.overdraft_limit,
                                    r.key_version, r.algorithm_id, r.random, {});
        return r.ok();
    }

    bool cmd_initupdate(const std::vector<std::string>& args) {
        require_args(args, 2, 2);
        auto r = initialize_for_update(card_, parse_hex_u8(args[0], "key id"),
                                       parse_hex_bytes(args[1], "terminal id"));
        print_sw(r);
        if (r.ok()) print_load_like(r.old_balance, r.online_txn_seq, r.old_overdraft_limit,
                                    r.key_version, r.algorithm_id, r.random, r.mac1);
        return r.ok();
    }

    bool cmd_updateoverdraw(const std::vector<std::string>& args) {
        require_args(args, 4, 4);
        auto r = update_overdraw_limit(card_, parse_u32(args[0], "new limit"),
                                       parse_date_arg(args[1]), parse_time_arg(args[2]),
                                       parse_hex_bytes(args[3], "MAC2"));
        print_sw(r);
        if (!r.tac.empty()) print_bytes("tac", r.tac);
        return r.ok();
    }

    bool cmd_initgrey(const std::vector<std::string>& args) {
        require_args(args, 3, 3);
        auto r = initialize_for_grey_lock(card_, parse_wallet(args[0]),
                                          parse_hex_u8(args[1], "key id"),
                                          parse_hex_bytes(args[2], "terminal id"));
        print_sw(r);
        if (r.ok()) print_load_like(r.old_balance, r.online_txn_seq, r.overdraft_limit,
                                    r.key_version, r.algorithm_id, r.random, {});
        return r.ok();
    }

    bool cmd_initgreyunlock(const std::vector<std::string>& args) {
        require_args(args, 3, 3);
        auto r = initialize_for_grey_unlock(card_, parse_wallet(args[0]),
                                            parse_hex_u8(args[1], "key id"),
                                            parse_hex_bytes(args[2], "terminal id"));
        print_sw(r);
        if (r.ok()) {
            std::cout << "balance=" << r.balance << "\n"
                      << "offline_seq=" << r.offline_txn_seq << "\n"
                      << "online_seq=" << r.online_txn_seq << "\n";
            print_bytes("random", r.random);
            print_bytes("mac1", r.mac1);
            grey_unlock_state_.init = r;
            grey_unlock_state_.valid = true;
        }
        return r.ok();
    }

    bool cmd_getresponse(const std::vector<std::string>& args) {
        require_args(args, 1, 1);
        auto r = get_response(card_, parse_u8(args[0], "Le"));
        print_sw(r);
        if (!r.data.empty()) print_bytes("data", r.data);
        return r.ok();
    }

    bool cmd_unblock(const std::vector<std::string>& args) {
        return cmd_raw_ins(args, 0x2C, "unblock");
    }
    bool cmd_pull(const std::vector<std::string>& args) {
        return cmd_raw_ins(args, 0x30, "pull");
    }
    bool cmd_charge(const std::vector<std::string>& args) {
        return cmd_raw_ins(args, 0x32, "charge");
    }

    bool cmd_raw_ins(const std::vector<std::string>& args, uint8_t ins, const char* name) {
        (void)name;
        require_args(args, 2, 4);
        uint8_t p1 = parse_hex_byte(args[0], "P1");
        uint8_t p2 = parse_hex_byte(args[1], "P2");
        Bytes data;
        if (args.size() >= 3) data = parse_hex_bytes(args[2], "data");
        std::optional<uint8_t> le;
        if (args.size() >= 4) le = parse_u8(args[3], "Le");
        ApduResponse r = card_.send(0x80, ins, p1, p2, data, le);
        print_apdu_response(r);
        return r.ok();
    }

    // --------------------------------------------------------------- scan

    bool cmd_scan(const std::vector<std::string>& args) {
        DirectoryScanOptions opt;
        bool recursive_set = false;
        for (size_t i = 0; i < args.size(); ++i) {
            const std::string& a = args[i];
            auto need = [&](const char* what) -> const std::string& {
                if (i + 1 >= args.size()) throw UsageError(std::string("missing value for ") + what);
                return args[++i];
            };
            if (a == "--start-fid") {
                opt.start_by_name = false;
                opt.start_fid = parse_fid(need("--start-fid"));
            } else if (a == "--start-name") {
                opt.start_by_name = true;
                opt.start_name = string_to_bytes(need("--start-name"));
            } else if (a == "--start-name-hex") {
                opt.start_by_name = true;
                opt.start_name = parse_hex_bytes(need("--start-name-hex"), "start name");
            } else if (a == "--recursive") {
                opt.recursive = true;
                recursive_set = true;
            } else if (a == "--no-recursive") {
                opt.recursive = false;
                recursive_set = true;
            } else if (a == "--depth") {
                opt.max_depth = parse_u32(need("--depth"), "max depth");
            } else if (a == "--fids") {
                std::string list = need("--fids");
                std::stringstream ss(list);
                std::string item;
                while (std::getline(ss, item, ',')) {
                    if (!item.empty()) opt.explicit_fids.push_back(parse_fid(item));
                }
            } else if (a == "--fid-range") {
                std::string range = need("--fid-range");
                size_t dash = range.find('-');
                if (dash == std::string::npos) throw UsageError("--fid-range needs BEGIN-END");
                opt.fid_range_begin = parse_fid(range.substr(0, dash));
                opt.fid_range_end = parse_fid(range.substr(dash + 1));
            } else {
                throw UsageError("unknown scan option: " + a);
            }
        }
        (void)recursive_set;
        std::cout << scan_files_json(card_, opt);
        return true;
    }

    // ------------------------------------------------------ line protection

    bool cmd_lp(const std::vector<std::string>& args) {
        require_args(args, 1, 2);
        if (args[0] == "status") {
            std::cout << "line_protection=" << (lp_enabled_ ? "on" : "off")
                      << " encrypt=" << (lp_encrypt_ ? "on" : "off")
                      << " key=" << (lp_key_.empty() ? "-" : to_hex(lp_key_))
                      << " challenge="
                      << (last_challenge_.empty() ? "-" : to_hex(last_challenge_)) << "\n";
            return true;
        }
        if (args[0] == "key") {
            if (args.size() != 2) throw UsageError("lp key <key-hex>");
            lp_key_ = parse_hex_bytes(args[1], "line key");
            if (lp_key_.size() != 8 && lp_key_.size() != 16 && lp_key_.size() != 24) {
                throw UsageError("line key must be 8, 16 or 24 bytes");
            }
            std::cout << "line_key=" << to_hex(lp_key_) << "\n";
            return true;
        }
        if (args.size() != 1) throw UsageError("usage: lp on|off|status|key <hex>");
        if (args[0] == "on") {
            if (lp_key_.size() != 8 && lp_key_.size() != 16 && lp_key_.size() != 24) {
                throw UsageError("请先用 lp key <key-hex> 设置线路保护密钥");
            }
            lp_enabled_ = true;
        } else if (args[0] == "off") {
            lp_enabled_ = false;
        } else {
            throw UsageError("lp argument must be on|off|status|key");
        }
        std::cout << "line_protection=" << (lp_enabled_ ? "on" : "off") << "\n";
        return true;
    }

    bool cmd_lpenc(const std::vector<std::string>& args) {
        require_args(args, 1, 1);
        if (args[0] == "on") lp_encrypt_ = true;
        else if (args[0] == "off") lp_encrypt_ = false;
        else throw UsageError("lpenc argument must be on or off");
        std::cout << "line_encrypt=" << (lp_encrypt_ ? "on" : "off") << "\n";
        return true;
    }

    bool cmd_lpkey(const std::vector<std::string>& args) {
        require_args(args, 1, 1);
        lp_key_ = parse_hex_bytes(args[0], "line key");
        if (lp_key_.size() != 8 && lp_key_.size() != 16 && lp_key_.size() != 24) {
            throw UsageError("line key must be 8, 16 or 24 bytes");
        }
        std::cout << "line_key=" << to_hex(lp_key_) << "\n";
        return true;
    }
};

}  // namespace

// ---------------------------------------------------------------------------
// main
// ---------------------------------------------------------------------------

namespace {

void print_usage() {
    std::cout
        << "用法: fmcos-cli [options] [--command <cmd> ...]\n"
        << "选项:\n"
        << "  -c, --command <cmd>     执行一条命令（可重复），执行后退出\n"
        << "  -b, --backend <name>    传输后端: demo(默认), mock, pn532, pcsc\n"
        << "      --pn532-device <dev> PN532 串口设备（默认 /dev/ttyUSB0）\n"
        << "      --pcsc-reader <name> PC/SC 读卡器名称（默认第一个）\n"
        << "      --seed <n>          mock/demo 随机数种子\n"
        << "      --trace             启动时打开 APDU 交互打印\n"
        << "      --no-hint           关闭提示信息\n"
        << "      --no-readline       不使用 readline（无补全）\n"
        << "  -h, --help              显示帮助\n"
        << "      --version           显示版本\n"
        << "如果标准输入不是终端且未给出 -c，则按批处理模式逐行执行命令。\n";
}

}  // namespace

int main(int argc, char** argv) {
    std::string backend = "demo";
    std::string backend_arg;
    uint32_t seed = 0;
    bool force_trace = false;
    bool no_hint = false;
    bool no_readline = false;
    std::vector<std::string> commands;

    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        auto next = [&](const char* opt) -> std::string {
            if (i + 1 >= argc) {
                std::cerr << "选项 " << opt << " 缺少参数\n";
                std::exit(2);
            }
            return argv[++i];
        };
        if (a == "-h" || a == "--help") {
            print_usage();
            return 0;
        } else if (a == "--version") {
            std::cout << "fmcos-cli 1.0\n";
            return 0;
        } else if (a == "-c" || a == "--command") {
            commands.push_back(next("--command"));
        } else if (a == "-b" || a == "--backend") {
            backend = next("--backend");
        } else if (a == "--pn532-device") {
            backend = "pn532";
            backend_arg = next("--pn532-device");
        } else if (a == "--pcsc-reader") {
            backend = "pcsc";
            backend_arg = next("--pcsc-reader");
        } else if (a == "--seed") {
            seed = parse_u32(next("--seed"), "seed");
        } else if (a == "--trace") {
            force_trace = true;
        } else if (a == "--no-hint") {
            no_hint = true;
        } else if (a == "--no-readline") {
            no_readline = true;
        } else {
            std::cerr << "未知选项: " << a << "\n";
            print_usage();
            return 2;
        }
    }

    Cli cli;
    cli.hint_enabled = !no_hint;
    if (!cli.set_backend(backend, backend_arg, seed)) return 1;
    if (force_trace) cli.set_trace(true);

    if (!commands.empty()) {
        int rc = 0;
        for (const auto& c : commands) {
            rc = cli.execute_line(c);
        }
        return rc;
    }

    bool interactive = isatty(STDIN_FILENO) && isatty(STDOUT_FILENO);
    if (!interactive) {
        std::string line;
        int rc = 0;
        while (std::getline(std::cin, line)) {
            rc = cli.execute_line(line);
        }
        return rc;
    }

    bool use_readline = false;
    if (!no_readline) use_readline = cli.load_readline();
    cli.print_banner();
    if (!use_readline) {
        std::cout << "提示: 未加载 libreadline，补全不可用。\n";
    }

    int rc = 0;
    std::string prompt = "fmcos:" + cli.backend_name() + "> ";
    while (true) {
        std::optional<std::string> line;
        if (use_readline) {
            line = cli.readline()->read_line(prompt);
        } else {
            std::cout << prompt << std::flush;
            std::string s;
            if (!std::getline(std::cin, s)) break;
            line = s;
        }
        if (!line.has_value()) break;
        auto toks = tokenize(*line);
        if (toks.empty()) continue;
        if (toks[0] == "exit" || toks[0] == "quit") {
            std::cout << "bye\n";
            break;
        }
        rc = cli.execute_line(*line);
        (void)rc;
        // Prompt backend name may change after `backend`.
        prompt = "fmcos:" + cli.backend_name() + "> ";
    }
    return 0;
}
