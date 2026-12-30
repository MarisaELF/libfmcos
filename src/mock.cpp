#include "fmcos/mock.hpp"

#include <algorithm>
#include <cstring>
#include <map>
#include <memory>
#include <stdexcept>
#include <vector>

#include "fmcos/crypto.hpp"

namespace fmcos {

namespace {

struct KeyEntry {
    uint8_t type = 0x39;  // 0x39 DES key, 0x3A PIN
    uint8_t usage = 0xF0;
    uint8_t change = 0xFF;
    uint8_t next_state = 0;
    uint8_t max_tries = 3;
    uint8_t tries_left = 3;
    Bytes material;
};

struct Node {
    uint16_t fid = 0;
    uint8_t type = 0;  // FileType raw byte (without protection bits)
    Bytes name;
    Bytes data;                // binary file contents
    uint16_t space = 0;
    std::vector<Bytes> records;  // record files
    uint8_t record_count = 0;
    uint8_t record_length = 0;
    bool cyclic = false;
    uint8_t txn_record_sfi = 0x01;
    uint16_t df_short_id = 0;

    // Wallet state
    uint32_t balance = 0;
    uint32_t overdraft = 0;
    uint16_t online_seq = 0;
    uint16_t offline_seq = 0;
    uint8_t key_version = 1;
    uint8_t algorithm = 1;

    // FMCOS keys are identified by both key type and key identifier.  A
    // directory may contain e.g. external-auth 39/00, line-protection 36/00
    // and PIN 3A/00 at the same time.
    std::map<std::pair<uint8_t, uint8_t>, KeyEntry> keys;
    std::vector<std::unique_ptr<Node>> children;
    Node* parent = nullptr;

    bool is_df() const { return (type & 0x3F) == 0x38; }
    bool is_binary() const { return (type & 0x3F) == 0x28; }
    bool is_record() const {
        uint8_t t = type & 0x3F;
        return t == 0x2A || t == 0x2C || t == 0x2E;
    }
    bool is_wallet() const { return (type & 0x3F) == 0x2F; }
    bool is_keyfile() const { return (type & 0x3F) == 0x3F; }

    Node* find_child(uint16_t id) {
        for (auto& c : children) {
            if (c->fid == id) return c.get();
        }
        return nullptr;
    }
};

struct PendingTxn {
    enum Kind {
        None,
        Load,
        Purchase,
        Capp,
        Cash,
        UpdateOverdraw,
        Unload,
        GreyLock,
        GreyUnlock,
    };
    Kind kind = None;
    Node* wallet = nullptr;
    uint8_t key_id = 0;
    uint8_t wallet_type = 1;  // 1 ED, 2 EP
    uint32_t amount = 0;
    Bytes terminal_id;
    uint16_t seq = 0;
    uint8_t random[4] = {0, 0, 0, 0};
    Bytes process_key;
    uint8_t txn_type = 0;
    uint32_t grey_seq = 0;
};

struct Command {
    uint8_t cla = 0;
    uint8_t ins = 0;
    uint8_t p1 = 0;
    uint8_t p2 = 0;
    Bytes data;
    std::optional<uint8_t> le;
};

Command parse_command(const Bytes& raw) {
    if (raw.size() < 4) throw std::invalid_argument("command APDU shorter than 4 bytes");
    Command c;
    c.cla = raw[0];
    c.ins = raw[1];
    c.p1 = raw[2];
    c.p2 = raw[3];
    if (raw.size() == 4) return c;
    if (raw.size() == 5) {
        c.le = raw[4];
        return c;
    }
    uint8_t lc = raw[4];
    if (raw.size() < static_cast<size_t>(5 + lc)) {
        throw std::invalid_argument("command APDU truncated Lc data");
    }
    c.data.assign(raw.begin() + 5, raw.begin() + 5 + lc);
    if (raw.size() > static_cast<size_t>(5 + lc)) c.le = raw[5 + lc];
    return c;
}

Bytes response(const Bytes& data, uint16_t sw = 0x9000) {
    Bytes out = data;
    out.push_back(static_cast<uint8_t>(sw >> 8));
    out.push_back(static_cast<uint8_t>(sw & 0xFF));
    return out;
}

Bytes status(uint16_t sw) { return response({}, sw); }

}  // namespace

struct MockCard::Impl {
    std::unique_ptr<Node> mf;
    Node* selected = nullptr;
    uint32_t rng_state = 0x12345678u;
    Bytes challenge;
    PendingTxn pending;
    bool blocked = false;
    bool app_locked = false;
    int wallet_order = 0;

    Impl() { reset(); }

    static void reset_node(Node& n) {
        n.data.clear();
        n.records.clear();
        n.keys.clear();
        n.children.clear();
    }

    void reset() {
        mf = std::make_unique<Node>();
        mf->fid = 0x3F00;
        mf->type = 0x38;
        mf->name = string_to_bytes("1PAY.SYS.DDF01");
        mf->space = 0x7FFF;
        selected = mf.get();
        challenge.clear();
        pending = PendingTxn{};
        blocked = false;
        app_locked = false;
        wallet_order = 0;
    }

    uint32_t next_u32() {
        rng_state ^= rng_state << 13;
        rng_state ^= rng_state >> 17;
        rng_state ^= rng_state << 5;
        if (rng_state == 0) rng_state = 0x9E3779B9u;
        return rng_state;
    }

    Bytes random_bytes(size_t n) {
        Bytes out(n);
        for (size_t i = 0; i < n; ++i) out[i] = static_cast<uint8_t>(next_u32() >> 24);
        return out;
    }

    Node* current_df() {
        Node* n = selected;
        while (n && !n->is_df()) n = n->parent;
        return n ? n : mf.get();
    }

    Node* keys_owner() {
        Node* n = selected;
        while (n && !n->is_df() && !n->is_keyfile()) n = n->parent;
        if (!n) return mf.get();
        if (n->is_df()) return n;
        return n->parent ? n->parent : mf.get();
    }

    Node* add_child(Node* parent, std::unique_ptr<Node> child) {
        child->parent = parent;
        Node* raw = child.get();
        parent->children.push_back(std::move(child));
        return raw;
    }

    static Node* find_name_in(Node* node, const Bytes& name) {
        for (auto& c : node->children) {
            if (c->is_df() && c->name == name) return c.get();
            if (c->is_df()) {
                if (Node* found = find_name_in(c.get(), name)) return found;
            }
        }
        return nullptr;
    }

    Node* select_any(uint16_t fid) {
        if (fid == 0x3F00) return mf.get();
        return current_df()->find_child(fid);
    }

    // ---------------------------------------------------------------- demo

    void install_demo() {
        reset();
        wallet_order = 0;

        // Add a key file under the ADF later, but keys live on the ADF node.
        auto adf = std::make_unique<Node>();
        adf->fid = MockCard::DEMO_ADF_FID;
        adf->type = 0x38;
        adf->name = from_hex("A00000000386980701");
        adf->space = 0x1000;
        Node* adf_ptr = add_child(mf.get(), std::move(adf));

        auto add_key = [&](Node* df, uint8_t id, const char* hex, uint8_t type = 0x39) {
            KeyEntry k;
            k.type = type;
            k.material = from_hex(hex);
            if (type == 0x3A) {
                k.max_tries = 3;
                k.tries_left = 3;
                k.next_state = 1;
            }
            df->keys[{id, normalized_key_type(type)}] = k;
        };

        add_key(adf_ptr, 0x00, "0102030405060708");  // master / external auth
        add_key(adf_ptr, 0x01, "1111111111111111");  // load
        add_key(adf_ptr, 0x02, "2222222222222222");  // purchase
        add_key(adf_ptr, 0x03, "3333333333333333");  // unload
        add_key(adf_ptr, 0x04, "4444444444444444");  // update overdraft
        add_key(adf_ptr, 0x05, "5555555555555555");  // grey lock
        add_key(adf_ptr, 0x06, "6666666666666666");  // reload PIN
        add_key(adf_ptr, 0x07, "8888888888888888");  // line protection (legacy id)
        add_key(adf_ptr, 0x00, "8888888888888888", 0x36);  // line protection
        add_key(adf_ptr, 0x08, "123456", 0x3A);      // PIN (BCD 12 34 56)

        // Key file 0010.
        auto kf = std::make_unique<Node>();
        kf->fid = 0x0010;
        kf->type = 0x3F;
        kf->space = 0x100;
        kf->df_short_id = 0;
        add_child(adf_ptr, std::move(kf));

        // Binary file 0015.
        auto bin = std::make_unique<Node>();
        bin->fid = 0x0015;
        bin->type = 0x28;
        bin->space = 32;
        bin->data.assign(32, 0);
        add_child(adf_ptr, std::move(bin));

        // Cyclic transaction record file 0018 (10 x 16).
        auto rec = std::make_unique<Node>();
        rec->fid = 0x0018;
        rec->type = 0x2E;
        rec->record_count = 10;
        rec->record_length = 16;
        rec->cyclic = true;
        add_child(adf_ptr, std::move(rec));

        // ED wallet 0001 and EP wallet 0002.
        auto ed = std::make_unique<Node>();
        ed->fid = 0x0001;
        ed->type = 0x2F;
        ed->space = 0x0208;
        ed->balance = 10000;
        ed->overdraft = 0;
        ed->online_seq = 1;
        ed->offline_seq = 1;
        ed->key_version = 1;
        ed->algorithm = 1;
        add_child(adf_ptr, std::move(ed));

        auto ep = std::make_unique<Node>();
        ep->fid = 0x0002;
        ep->type = 0x2F;
        ep->space = 0x0208;
        ep->balance = 5000;
        ep->overdraft = 0;
        ep->online_seq = 1;
        ep->offline_seq = 1;
        ep->key_version = 1;
        ep->algorithm = 1;
        add_child(adf_ptr, std::move(ep));

        // Nested DF 3F02 with binary 0003.
        auto sub = std::make_unique<Node>();
        sub->fid = MockCard::DEMO_SUBDF_FID;
        sub->type = 0x38;
        sub->name = string_to_bytes("SUBAPP.01");
        sub->space = 0x100;
        Node* sub_ptr = add_child(adf_ptr, std::move(sub));

        auto sub_bin = std::make_unique<Node>();
        sub_bin->fid = 0x0003;
        sub_bin->type = 0x28;
        sub_bin->space = 16;
        sub_bin->data.assign(16, 0);
        add_child(sub_ptr, std::move(sub_bin));
    }

    // -------------------------------------------------------------- helpers

    Bytes make_fci(const Node* df) {
        Bytes body;
        body.push_back(0x84);
        body.push_back(static_cast<uint8_t>(df->name.size()));
        body.insert(body.end(), df->name.begin(), df->name.end());
        Bytes a5;
        a5.push_back(0x88);
        a5.push_back(0x01);
        a5.push_back(static_cast<uint8_t>(df->df_short_id ? df->df_short_id : 1));
        body.push_back(0xA5);
        body.push_back(static_cast<uint8_t>(a5.size()));
        body.insert(body.end(), a5.begin(), a5.end());

        Bytes out;
        out.push_back(0x6F);
        out.push_back(static_cast<uint8_t>(body.size()));
        out.insert(out.end(), body.begin(), body.end());
        return out;
    }

    static uint8_t normalized_key_type(uint8_t type) {
        return static_cast<uint8_t>(type & 0x3F);
    }

    KeyEntry* find_key_exact(uint8_t id, uint8_t type) {
        Node* owner = keys_owner();
        auto it = owner->keys.find({id, normalized_key_type(type)});
        if (it == owner->keys.end()) return nullptr;
        return &it->second;
    }

    KeyEntry* find_key(uint8_t id, int preferred_type = -1) {
        Node* owner = keys_owner();
        if (preferred_type >= 0) {
            uint8_t t = normalized_key_type(static_cast<uint8_t>(preferred_type));
            auto it = owner->keys.find({id, t});
            if (it != owner->keys.end()) return &it->second;
            // PIN / line-protection / reload keys must never fall back to a
            // different key type that happens to share the same id.
            if (t == 0x3A || t == 0x36 || t == 0x38) return nullptr;
        }
        KeyEntry* first = nullptr;
        for (auto& entry : owner->keys) {
            if (entry.first.first != id) continue;
            if (preferred_type < 0 &&
                normalized_key_type(entry.second.type) == 0x39) {
                return &entry.second;
            }
            if (!first) first = &entry.second;
        }
        // Legacy demo cards stored all keys with type 0x39; fall back by id.
        return first;
    }

    KeyEntry* find_key_of_type(uint8_t type, int preferred_id = -1,
                               int fallback_id = -1) {
        if (preferred_id >= 0) {
            if (KeyEntry* k = find_key_exact(static_cast<uint8_t>(preferred_id), type))
                return k;
            // Legacy demo layouts sometimes use a different id for the same
            // functional key.
            if (fallback_id >= 0) {
                if (KeyEntry* k = find_key_exact(static_cast<uint8_t>(fallback_id), type))
                    return k;
            }
        }
        Node* owner = keys_owner();
        for (auto& entry : owner->keys) {
            if (normalized_key_type(entry.second.type) == normalized_key_type(type))
                return &entry.second;
        }
        if (fallback_id >= 0) return find_key(static_cast<uint8_t>(fallback_id));
        return nullptr;
    }

    Bytes key_material(uint8_t id, const Bytes& fallback = Bytes(8, 0),
                       int preferred_type = -1) {
        KeyEntry* k = find_key(id, preferred_type);
        if (!k) return fallback;
        return k->material;
    }

    Bytes line_key_material(const Bytes& fallback = Bytes(8, 0)) {
        KeyEntry* k = find_key_of_type(0x36, 0x00, 0x07);
        return k ? k->material : fallback;
    }

    Node* find_wallet(uint8_t type) {
        Node* df = current_df();
        Node* first = nullptr;
        Node* second = nullptr;
        for (auto& c : df->children) {
            if (!c->is_wallet()) continue;
            if (!first) first = c.get();
            else if (!second) second = c.get();
        }
        if (type == 0x01) {
            if (Node* w = df->find_child(0x0001)) {
                if (w->is_wallet()) return w;
            }
            return first;
        }
        if (type == 0x02) {
            if (Node* w = df->find_child(0x0002)) {
                if (w->is_wallet()) return w;
            }
            return second ? second : first;
        }
        return nullptr;
    }

    WalletType walletTypeFromP2(uint8_t p2) const {
        return p2 == 0x02 ? WalletType::EP : WalletType::ED;
    }

    bool check_mac4(const Bytes& key, const Bytes& got, uint8_t cla, uint8_t ins, uint8_t p1,
                    uint8_t p2, uint8_t lc, const Bytes& data) {
        if (got.size() != 4) return false;
        if (key.size() != 8 && key.size() != 16 && key.size() != 24) return false;
        if (challenge.size() < 4) return true;  // permissive when no challenge was issued
        return command_mac(key, cla, ins, p1, p2, lc, data, challenge) == got;
    }

    bool verify_line_mac(const Command& c, uint8_t p1, uint8_t p2, uint8_t lc,
                         const Bytes& data) {
        KeyEntry* line = find_key_of_type(0x36, 0x00, 0x07);
        if (!line || line->material.empty()) return true;
        Bytes mac(c.data.end() - 4, c.data.end());
        return check_mac4(line->material, mac, c.cla, c.ins, p1, p2, lc, data);
    }

    void parse_key_record(const Bytes& data, KeyEntry& out) {
        if (data.size() < 5) throw std::runtime_error("short key record");
        out.type = data[0];
        out.usage = data[1];
        out.change = data[2];
        out.next_state = data[3];
        uint8_t err = data[4];
        out.max_tries = static_cast<uint8_t>(err >> 4);
        out.tries_left = static_cast<uint8_t>(err & 0x0F);
        out.material.assign(data.begin() + 5, data.end());
    }

    Bytes handle_select(const Command& c) {
        if (c.cla == 0x00 && c.p1 == 0xA4) {
            // normal select handled outside
        }
        Node* target = nullptr;
        if (c.p1 == 0x00) {
            if (c.data.size() != 2) return status(0x6700);
            uint16_t fid = static_cast<uint16_t>((c.data[0] << 8) | c.data[1]);
            if (fid == 0x3F00) {
                target = mf.get();
            } else {
                Node* df = current_df();
                target = df->find_child(fid);
                if (!target && selected != mf.get()) {
                    // Allow selecting MF only; other files are searched in the current DF.
                }
            }
        } else if (c.p1 == 0x04) {
            target = find_name_in(mf.get(), c.data);
        } else {
            return status(0x6A86);
        }
        if (!target) return status(0x6A82);
        selected = target;
        if (target->is_df()) return response(make_fci(target));
        return response({});
    }

    std::pair<Node*, uint16_t> address_node(uint8_t p1, uint8_t p2) {
        uint16_t offset = 0;
        Node* node = nullptr;
        if (p1 & 0x80) {
            uint8_t sfi = static_cast<uint8_t>(p1 & 0x7F);
            offset = p2;
            Node* df = current_df();
            if (selected && selected->is_binary()) node = selected;
            if (!node) {
                for (auto& c : df->children) {
                    if ((c->is_binary() || c->is_record()) && sfi == 1) {
                        node = c.get();
                        break;
                    }
                }
            }
        } else {
            offset = static_cast<uint16_t>((p1 << 8) | p2);
            if (selected && (selected->is_binary() || selected->is_wallet())) node = selected;
        }
        return {node, offset};
    }

    Bytes handle_read_binary(const Command& c) {
        Node* node = nullptr;
        uint16_t offset = 0;
        if (c.p1 & 0x80) {
            uint8_t sfi = static_cast<uint8_t>(c.p1 & 0x7F);
            offset = c.p2;
            // short FID: try child whose fid high byte matches 0 or whose sfi matches
            Node* df = current_df();
            if (selected && selected->is_binary() && sfi == 1) node = selected;
            if (!node) {
                for (auto& ch : df->children) {
                    if (ch->is_binary()) {
                        if ((ch->fid & 0x1F) == (sfi & 0x1F) || (ch->fid >> 8) == sfi) {
                            node = ch.get();
                            break;
                        }
                    }
                }
            }
            if (!node && selected && selected->is_binary()) node = selected;
        } else {
            offset = static_cast<uint16_t>((c.p1 << 8) | c.p2);
            if (selected && (selected->is_binary() || selected->is_wallet())) node = selected;
        }
        if (!node) return status(0x6985);
        if (node->is_wallet()) {
            Bytes b = be32(node->balance);
            return response(b);
        }
        if (offset >= node->data.size()) {
            if (offset == node->data.size()) return response({});
            return status(0x6B00);
        }
        uint8_t le = c.le.value_or(0);
        size_t want = le == 0 ? 256 : le;
        size_t avail = node->data.size() - offset;
        size_t n = std::min(want, avail);
        Bytes out(node->data.begin() + offset, node->data.begin() + offset + n);
        if ((c.cla & 0x04) && (node->type & 0xC0)) {
            Bytes key = line_key_material();
            if ((node->type & 0x40) && !out.empty()) {
                try {
                    out = pboc_encrypt_data(key, out);
                } catch (...) {
                    return status(0x9302);
                }
            }
            Bytes mac(4, 0);
            try {
                mac = transaction_mac(key, out);
            } catch (...) {
            }
            out.insert(out.end(), mac.begin(), mac.end());
        }
        return response(out);
    }

    Bytes handle_update_binary(const Command& c) {
        Node* node = nullptr;
        uint16_t offset = 0;
        if (c.p1 & 0x80) {
            offset = c.p2;
            if (selected && selected->is_binary()) {
                node = selected;
            } else {
                uint8_t sfi = static_cast<uint8_t>(c.p1 & 0x7F);
                for (auto& ch : current_df()->children) {
                    if (ch->is_binary() && ((ch->fid & 0x1F) == (sfi & 0x1F) ||
                                            (ch->fid >> 8) == sfi)) {
                        node = ch.get();
                        break;
                    }
                }
            }
        } else {
            offset = static_cast<uint16_t>((c.p1 << 8) | c.p2);
            if (selected && selected->is_binary()) node = selected;
        }
        if (!node) return status(0x6985);
        Bytes payload = c.data;
        if ((c.cla & 0x04) && c.data.size() >= 4) {
            // Secure messaging: (optionally encrypted) payload || MAC
            if (!verify_line_mac(c, c.p1, c.p2, static_cast<uint8_t>(c.data.size()),
                                 Bytes(c.data.begin(), c.data.end() - 4))) {
                return status(0x9302);
            }
            payload.assign(c.data.begin(), c.data.end() - 4);
            if (node->type & 0x40) {
                try {
                    payload = pboc_decrypt_data(line_key_material(), payload);
                } catch (...) {
                    return status(0x9302);
                }
            }
        }
        if (offset >= node->data.size()) return status(0x6B00);
        if (offset + payload.size() > node->data.size()) return status(0x6B00);
        std::copy(payload.begin(), payload.end(), node->data.begin() + offset);
        return response({});
    }

    Bytes handle_read_record(const Command& c) {
        Node* node = nullptr;
        uint8_t sfi = static_cast<uint8_t>((c.p2 >> 3) & 0x1F);
        uint8_t mode = static_cast<uint8_t>(c.p2 & 0x07);
        if (selected && selected->is_record()) {
            node = selected;
        } else {
            for (auto& ch : current_df()->children) {
                if (ch->is_record()) {
                    node = ch.get();
                    break;
                }
            }
        }
        if (!node) return status(0x6985);
        (void)sfi;
        if (node->records.empty()) return status(0x6A83);
        size_t idx = 0;
        if (mode == 0x04) {
            if (c.p1 == 0) return status(0x6A83);
            idx = c.p1 - 1;
            if (idx >= node->records.size()) return status(0x6A83);
        } else {
            // Tag search: return first record whose first byte equals P1.
            bool found = false;
            if (mode == 0x00 || mode == 0x01) {
                for (size_t i = 0; i < node->records.size(); ++i) {
                    if (!node->records[i].empty() && node->records[i][0] == c.p1) {
                        idx = i;
                        found = true;
                        break;
                    }
                }
            }
            if (!found) return status(0x6A83);
        }
        return response(node->records[idx]);
    }

    Bytes handle_update_record(const Command& c) {
        Node* node = nullptr;
        uint8_t mode = static_cast<uint8_t>(c.p2 & 0x07);
        if (selected && selected->is_record()) node = selected;
        else {
            for (auto& ch : current_df()->children) {
                if (ch->is_record()) {
                    node = ch.get();
                    break;
                }
            }
        }
        if (!node) return status(0x6985);
        Bytes payload = c.data;
        if ((c.cla & 0x04) && c.data.size() >= 4) {
            if (!verify_line_mac(c, c.p1, c.p2, static_cast<uint8_t>(c.data.size()),
                                 Bytes(c.data.begin(), c.data.end() - 4))) {
                return status(0x9302);
            }
            payload.assign(c.data.begin(), c.data.end() - 4);
        }
        size_t idx = 0;
        if (mode == 0x04) {
            if (c.p1 == 0) return status(0x6A83);
            idx = c.p1 - 1;
        } else {
            bool found = false;
            for (size_t i = 0; i < node->records.size(); ++i) {
                if (!node->records[i].empty() && node->records[i][0] == c.p1) {
                    idx = i;
                    found = true;
                    break;
                }
            }
            if (!found) {
                idx = node->records.size();
            }
        }
        while (node->records.size() <= idx) node->records.emplace_back(node->record_length, 0);
        if (payload.size() > node->record_length && node->record_length != 0) {
            return status(0x6700);
        }
        Bytes& rec = node->records[idx];
        if (rec.size() < node->record_length) rec.resize(node->record_length, 0);
        std::copy(payload.begin(), payload.end(), rec.begin());
        return response({});
    }

    Bytes handle_append_record(const Command& c) {
        Node* node = nullptr;
        if (selected && selected->is_record()) node = selected;
        else {
            for (auto& ch : current_df()->children) {
                if (ch->is_record()) {
                    node = ch.get();
                    break;
                }
            }
        }
        if (!node) return status(0x6985);
        Bytes payload = c.data;
        if ((c.cla & 0x04) && c.data.size() >= 4) {
            payload.assign(c.data.begin(), c.data.end() - 4);
        }
        if (node->record_count && node->records.size() >= node->record_count) {
            if (node->cyclic) {
                node->records.erase(node->records.begin());
            } else {
                return status(0x6A84);
            }
        }
        Bytes rec = payload;
        if (node->record_length) rec.resize(node->record_length, 0);
        node->records.push_back(rec);
        return response({});
    }

    Bytes handle_verify_pin(const Command& c) {
        KeyEntry* k = find_key(c.p2, 0x3A);
        if (!k || normalized_key_type(k->type) != 0x3A) return status(0x6A88);
        if (k->tries_left == 0) return status(0x6983);
        Bytes pin = c.data;
        if ((c.cla & 0x04) && pin.size() >= 4) pin.assign(pin.begin(), pin.end() - 4);
        if (pin == k->material) {
            k->tries_left = k->max_tries;
            return response({});
        }
        if (k->tries_left > 0) --k->tries_left;
        if (k->tries_left == 0) return status(0x6983);
        return status(static_cast<uint16_t>(0x63C0 | k->tries_left));
    }

    Bytes handle_external_auth(const Command& c) {
        if (c.data.size() != 8) return status(0x6700);
        KeyEntry* k = find_key(c.p2, 0x39);
        if (!k || normalized_key_type(k->type) != 0x39) return status(0x6A88);
        if (k->tries_left == 0) return status(0x6983);
        if (challenge.size() < 4) return status(0x6985);
        Bytes block = challenge;
        while (block.size() < 8) block.push_back(0);
        block.resize(8);
        Bytes expected;
        try {
            expected = cipher_encrypt_block(k->material, block);
        } catch (...) {
            return status(0x6A88);
        }
        if (expected == c.data) {
            k->tries_left = k->max_tries;
            return response({});
        }
        if (k->tries_left > 0) --k->tries_left;
        if (k->tries_left == 0) return status(0x6983);
        return status(static_cast<uint16_t>(0x63C0 | k->tries_left));
    }

    Bytes handle_internal_auth(const Command& c) {
        KeyEntry* k = find_key(c.p2);
        if (!k) return status(0x6A88);
        try {
            if (c.p1 == 0x00) {
                return response(cipher_encrypt_block(k->material, c.data));
            }
            if (c.p1 == 0x01) {
                return response(cipher_decrypt_block(k->material, c.data));
            }
            if (c.p1 == 0x02) {
                return response(transaction_mac(k->material, c.data));
            }
        } catch (...) {
            return status(0x6A80);
        }
        return status(0x6A86);
    }

    Bytes handle_write_key(const Command& c) {
        if (c.data.size() < 5) return status(0x6700);
        uint8_t id = c.p2;
        KeyEntry key;
        parse_key_record(c.data, key);
        Node* owner = keys_owner();
        uint8_t type = normalized_key_type(key.type);
        std::pair<uint8_t, uint8_t> slot{id, type};
        if (c.p1 == 0x01) {
            if (owner->keys.count(slot)) return status(0x6A80);
            owner->keys[slot] = key;
        } else {
            auto it = owner->keys.find(slot);
            if (it == owner->keys.end()) return status(0x6A88);
            key.tries_left = key.max_tries;
            it->second = key;
        }
        return response({});
    }

    Bytes handle_create_file(const Command& c) {
        if (c.data.size() < 7) return status(0x6700);
        uint16_t fid = static_cast<uint16_t>((c.p1 << 8) | c.p2);
        Node* df = current_df();
        if (df->find_child(fid)) return status(0x6A80);
        uint8_t raw_type = c.data[0];
        uint8_t base = static_cast<uint8_t>(raw_type & 0x3F);
        auto node = std::make_unique<Node>();
        node->fid = fid;
        node->type = raw_type;
        node->space = static_cast<uint16_t>((c.data[1] << 8) | c.data[2]);
        switch (base) {
            case 0x38: {
                if (c.data.size() < 13) return status(0x6700);
                node->name.assign(c.data.begin() + 8, c.data.end());
                break;
            }
            case 0x28: {
                node->data.assign(node->space, 0);
                break;
            }
            case 0x2A:
            case 0x2C:
            case 0x2E: {
                node->record_count = c.data[1];
                node->record_length = c.data[2];
                node->cyclic = (base == 0x2E);
                if (base == 0x2A && node->record_count && node->record_length) {
                    for (uint8_t i = 0; i < node->record_count; ++i) {
                        node->records.emplace_back(node->record_length, 0);
                    }
                }
                break;
            }
            case 0x2F: {
                node->space = 0x0208;
                node->txn_record_sfi = c.data[6];
                node->balance = 0;
                node->online_seq = 0;
                node->offline_seq = 0;
                break;
            }
            case 0x3F: {
                node->df_short_id = c.data[3];
                break;
            }
            default:
                return status(0x6A80);
        }
        add_child(df, std::move(node));
        return response({});
    }

    Bytes handle_erase_df(const Command& c) {
        (void)c;
        if (!selected || !selected->is_df()) return status(0x6985);
        if (selected == mf.get()) return status(0x6985);
        selected->children.clear();
        return response({});
    }

    // ------------------------------------------------------- transactions

    Bytes handle_initialize(const Command& c) {
        if (c.data.size() < 7) return status(0x6700);
        uint8_t key_id = c.data[0];
        Node* wallet = find_wallet(c.p2);
        if (!wallet && (c.p1 == 0x00 || c.p1 == 0x01 || c.p1 == 0x03 || c.p1 == 0x05)) {
            return status(0x6A82);
        }
        if (c.p1 == 0x00 || c.p1 == 0x05) {  // load / unload
            if (c.data.size() != 11) return status(0x6700);
            uint32_t amount = read_be32(c.data.data() + 1);
            Bytes terminal(c.data.begin() + 5, c.data.begin() + 11);
            pending = PendingTxn{};
            pending.kind = c.p1 == 0x00 ? PendingTxn::Load : PendingTxn::Unload;
            pending.wallet = wallet;
            pending.key_id = key_id;
            pending.wallet_type = c.p2;
            pending.amount = amount;
            pending.terminal_id = terminal;
            pending.seq = wallet->online_seq;
            pending.random[0] = static_cast<uint8_t>(next_u32() >> 24);
            pending.random[1] = static_cast<uint8_t>(next_u32() >> 24);
            pending.random[2] = static_cast<uint8_t>(next_u32() >> 24);
            pending.random[3] = static_cast<uint8_t>(next_u32() >> 24);
            pending.txn_type = c.p1 == 0x00 ? (c.p2 == 1 ? 0x01 : 0x02) : 0x03;
            uint8_t load_key_type = c.p1 == 0x00 ? 0x3F : 0x3D;
            Bytes key = key_material(key_id, Bytes(8, 0), load_key_type);
            Bytes random(pending.random, pending.random + 4);
            try {
                pending.process_key =
                    derive_process_key_online(key, random, wallet->online_seq);
            } catch (...) {
                pending.process_key = Bytes(8, 0);
            }
            Bytes mac1(4, 0);
            if (pending.process_key.size() >= 8) {
                try {
                    if (pending.kind == PendingTxn::Load) {
                        // build old_balance + amount + type + terminal
                        Bytes msg = be32(wallet->balance);
                        Bytes amt = be32(amount);
                        msg.insert(msg.end(), amt.begin(), amt.end());
                        msg.push_back(pending.txn_type);
                        msg.insert(msg.end(), terminal.begin(), terminal.end());
                        mac1 = transaction_mac(pending.process_key, msg);
                    } else {
                        Bytes msg = be32(wallet->balance);
                        Bytes amt = be32(amount);
                        msg.insert(msg.end(), amt.begin(), amt.end());
                        msg.push_back(0x03);
                        msg.insert(msg.end(), terminal.begin(), terminal.end());
                        mac1 = transaction_mac(pending.process_key, msg);
                    }
                } catch (...) {
                }
            }
            Bytes out = be32(wallet->balance);
            Bytes seq = be16(wallet->online_seq);
            out.insert(out.end(), seq.begin(), seq.end());
            out.push_back(wallet->key_version);
            out.push_back(wallet->algorithm);
            out.insert(out.end(), pending.random, pending.random + 4);
            out.insert(out.end(), mac1.begin(), mac1.end());
            return response(out);
        }
        if (c.p1 == 0x01 || c.p1 == 0x02 || c.p1 == 0x03) {  // purchase/cash/CAPP
            if (c.data.size() != 11) return status(0x6700);
            uint32_t amount = read_be32(c.data.data() + 1);
            Bytes terminal(c.data.begin() + 5, c.data.begin() + 11);
            pending = PendingTxn{};
            pending.kind = c.p1 == 0x01   ? PendingTxn::Purchase
                           : c.p1 == 0x02 ? PendingTxn::Cash
                                          : PendingTxn::Capp;
            pending.wallet = wallet;
            pending.key_id = key_id;
            pending.wallet_type = c.p2;
            pending.amount = amount;
            pending.terminal_id = terminal;
            pending.seq = wallet->offline_seq;
            pending.random[0] = static_cast<uint8_t>(next_u32() >> 24);
            pending.random[1] = static_cast<uint8_t>(next_u32() >> 24);
            pending.random[2] = static_cast<uint8_t>(next_u32() >> 24);
            pending.random[3] = static_cast<uint8_t>(next_u32() >> 24);
            pending.txn_type = c.p1 == 0x01 ? (c.p2 == 1 ? 0x05 : 0x06)
                               : c.p1 == 0x02 ? 0x04
                                              : 0x09;
            Bytes out = be32(wallet->balance);
            Bytes seq = be16(wallet->offline_seq);
            out.insert(out.end(), seq.begin(), seq.end());
            Bytes od = be24(wallet->overdraft);
            out.insert(out.end(), od.begin(), od.end());
            out.push_back(wallet->key_version);
            out.push_back(wallet->algorithm);
            out.insert(out.end(), pending.random, pending.random + 4);
            return response(out);
        }
        if (c.p1 == 0x04) {  // update overdraw
            if (c.data.size() != 7) return status(0x6700);
            Node* w = find_wallet(0x01);
            if (!w) return status(0x6A82);
            Bytes terminal(c.data.begin() + 1, c.data.begin() + 7);
            pending = PendingTxn{};
            pending.kind = PendingTxn::UpdateOverdraw;
            pending.wallet = w;
            pending.key_id = key_id;
            pending.terminal_id = terminal;
            pending.seq = w->online_seq;
            pending.random[0] = static_cast<uint8_t>(next_u32() >> 24);
            pending.random[1] = static_cast<uint8_t>(next_u32() >> 24);
            pending.random[2] = static_cast<uint8_t>(next_u32() >> 24);
            pending.random[3] = static_cast<uint8_t>(next_u32() >> 24);
            pending.txn_type = 0x07;
            Bytes key = key_material(key_id, Bytes(8, 0), 0x3C);
            Bytes random(pending.random, pending.random + 4);
            try {
                pending.process_key = derive_process_key_online(key, random, w->online_seq);
            } catch (...) {
                pending.process_key = Bytes(8, 0);
            }
            Bytes mac1(4, 0);
            if (pending.process_key.size() >= 8) {
                try {
                    Bytes msg = be32(w->balance);
                    Bytes od = be24(w->overdraft);
                    msg.insert(msg.end(), od.begin(), od.end());
                    msg.push_back(0x07);
                    msg.insert(msg.end(), terminal.begin(), terminal.end());
                    mac1 = transaction_mac(pending.process_key, msg);
                } catch (...) {
                }
            }
            Bytes out = be32(w->balance);
            Bytes seq = be16(w->online_seq);
            out.insert(out.end(), seq.begin(), seq.end());
            Bytes od = be24(w->overdraft);
            out.insert(out.end(), od.begin(), od.end());
            out.push_back(w->key_version);
            out.push_back(w->algorithm);
            out.insert(out.end(), pending.random, pending.random + 4);
            out.insert(out.end(), mac1.begin(), mac1.end());
            return response(out);
        }
        return status(0x6A86);
    }

    Bytes handle_credit_for_load(const Command& c) {
        if (pending.kind != PendingTxn::Load) return status(0x6985);
        if (c.data.size() != 11) return status(0x6700);
        if (pending.process_key.size() < 8) return status(0x9406);
        Bytes host_date(c.data.begin(), c.data.begin() + 4);
        Bytes host_time(c.data.begin() + 4, c.data.begin() + 7);
        Bytes mac2(c.data.begin() + 7, c.data.begin() + 11);
        try {
            Bytes msg = be32(pending.amount);
            msg.push_back(pending.txn_type);
            msg.insert(msg.end(), pending.terminal_id.begin(), pending.terminal_id.end());
            msg.insert(msg.end(), host_date.begin(), host_date.end());
            msg.insert(msg.end(), host_time.begin(), host_time.end());
            Bytes expected = transaction_mac(pending.process_key, msg);
            if (expected != mac2) {
                pending = PendingTxn{};
                return status(0x9302);
            }
            pending.wallet->balance += pending.amount;
            pending.wallet->online_seq++;
            Bytes tac = transaction_mac(pending.process_key,
                                        be32(pending.wallet->balance));
            pending = PendingTxn{};
            return response(tac);
        } catch (...) {
            pending = PendingTxn{};
            return status(0x9302);
        }
    }

    Bytes handle_credit_for_unload(const Command& c) {
        if (pending.kind != PendingTxn::Unload) return status(0x6985);
        if (c.data.size() != 11) return status(0x6700);
        if (pending.process_key.size() < 8) return status(0x9406);
        Bytes host_date(c.data.begin(), c.data.begin() + 4);
        Bytes host_time(c.data.begin() + 4, c.data.begin() + 7);
        Bytes mac2(c.data.begin() + 7, c.data.begin() + 11);
        try {
            Bytes msg = be32(pending.amount);
            msg.push_back(0x03);
            msg.insert(msg.end(), pending.terminal_id.begin(), pending.terminal_id.end());
            msg.insert(msg.end(), host_date.begin(), host_date.end());
            msg.insert(msg.end(), host_time.begin(), host_time.end());
            Bytes expected = transaction_mac(pending.process_key, msg);
            if (expected != mac2) {
                pending = PendingTxn{};
                return status(0x9302);
            }
            if (pending.wallet->balance < pending.amount) {
                pending = PendingTxn{};
                return status(0x9401);
            }
            uint16_t old_seq = pending.wallet->online_seq;
            pending.wallet->balance -= pending.amount;
            pending.wallet->online_seq++;
            Bytes msg3 = be32(pending.wallet->balance);
            Bytes seq = be16(old_seq);
            msg3.insert(msg3.end(), seq.begin(), seq.end());
            Bytes amt = be32(pending.amount);
            msg3.insert(msg3.end(), amt.begin(), amt.end());
            msg3.push_back(0x03);
            msg3.insert(msg3.end(), pending.terminal_id.begin(), pending.terminal_id.end());
            msg3.insert(msg3.end(), host_date.begin(), host_date.end());
            msg3.insert(msg3.end(), host_time.begin(), host_time.end());
            Bytes mac3 = transaction_mac(pending.process_key, msg3);
            pending = PendingTxn{};
            return response(mac3);
        } catch (...) {
            pending = PendingTxn{};
            return status(0x9302);
        }
    }

    Bytes handle_debit(const Command& c) {
        if (c.p1 == 0x03) return handle_credit_for_unload(c);
        if (c.p1 == 0x01) {
            if (pending.kind != PendingTxn::Purchase && pending.kind != PendingTxn::Cash &&
                pending.kind != PendingTxn::Capp) {
                return status(0x6985);
            }
            if (c.data.size() != 15) return status(0x6700);
            uint32_t txn_seq = read_be32(c.data.data());
            Bytes date(c.data.begin() + 4, c.data.begin() + 8);
            Bytes time(c.data.begin() + 8, c.data.begin() + 11);
            Bytes mac1(c.data.begin() + 11, c.data.begin() + 15);
            Bytes key = key_material(pending.key_id, Bytes(8, 0), 0x3E);
            Bytes random(pending.random, pending.random + 4);
            Bytes proc;
            try {
                proc = derive_process_key_offline(key, random, pending.seq, txn_seq);
            } catch (...) {
                return status(0x9406);
            }
            try {
                Bytes msg = be32(pending.amount);
                msg.push_back(pending.txn_type);
                msg.insert(msg.end(), pending.terminal_id.begin(), pending.terminal_id.end());
                msg.insert(msg.end(), date.begin(), date.end());
                msg.insert(msg.end(), time.begin(), time.end());
                Bytes expected = transaction_mac(proc, msg);
                if (expected != mac1) {
                    pending = PendingTxn{};
                    return status(0x9302);
                }
                uint64_t available =
                    static_cast<uint64_t>(pending.wallet->balance) + pending.wallet->overdraft;
                if (available < pending.amount) {
                    pending = PendingTxn{};
                    return status(0x9401);
                }
                if (pending.wallet->balance >= pending.amount) {
                    pending.wallet->balance -= pending.amount;
                } else {
                    pending.wallet->overdraft -= (pending.amount - pending.wallet->balance);
                    pending.wallet->balance = 0;
                }
                pending.wallet->offline_seq++;
                Bytes tac = transaction_mac(proc, be32(pending.amount));
                Bytes mac2 = transaction_mac(proc, be32(pending.amount));
                Bytes out = tac;
                out.insert(out.end(), mac2.begin(), mac2.end());
                pending = PendingTxn{};
                return response(out);
            } catch (...) {
                pending = PendingTxn{};
                return status(0x9302);
            }
        }
        return status(0x6A86);
    }

    Bytes handle_update_overdraw(const Command& c) {
        if (pending.kind != PendingTxn::UpdateOverdraw) return status(0x6985);
        if (c.data.size() != 14) return status(0x6700);
        uint32_t new_limit = read_be24(c.data.data());
        Bytes date(c.data.begin() + 3, c.data.begin() + 7);
        Bytes time(c.data.begin() + 7, c.data.begin() + 10);
        Bytes mac2(c.data.begin() + 10, c.data.begin() + 14);
        try {
            Bytes msg = be24(new_limit);
            msg.push_back(0x07);
            msg.insert(msg.end(), pending.terminal_id.begin(), pending.terminal_id.end());
            msg.insert(msg.end(), date.begin(), date.end());
            msg.insert(msg.end(), time.begin(), time.end());
            Bytes expected = transaction_mac(pending.process_key, msg);
            if (expected != mac2) {
                pending = PendingTxn{};
                return status(0x9302);
            }
            pending.wallet->overdraft = new_limit;
            pending.wallet->online_seq++;
            Bytes tac = transaction_mac(pending.process_key, be24(new_limit));
            pending = PendingTxn{};
            return response(tac);
        } catch (...) {
            pending = PendingTxn{};
            return status(0x9302);
        }
    }

    // --------------------------------------------------------- grey lock

    Bytes handle_grey_initialize(const Command& c) {
        if (c.data.size() != 7) return status(0x6700);
        uint8_t key_id = c.data[0];
        Bytes terminal(c.data.begin() + 1, c.data.begin() + 7);
        if (c.p1 == 0x08) {
            Node* wallet = find_wallet(c.p2);
            if (!wallet) return status(0x6A82);
            pending = PendingTxn{};
            pending.kind = PendingTxn::GreyLock;
            pending.wallet = wallet;
            pending.key_id = key_id;
            pending.wallet_type = c.p2;
            pending.terminal_id = terminal;
            pending.seq = wallet->online_seq;
            pending.random[0] = static_cast<uint8_t>(next_u32() >> 24);
            pending.random[1] = static_cast<uint8_t>(next_u32() >> 24);
            pending.random[2] = static_cast<uint8_t>(next_u32() >> 24);
            pending.random[3] = static_cast<uint8_t>(next_u32() >> 24);
            Bytes out = be32(wallet->balance);
            Bytes seq = be16(wallet->online_seq);
            out.insert(out.end(), seq.begin(), seq.end());
            Bytes od = be24(wallet->overdraft);
            out.insert(out.end(), od.begin(), od.end());
            out.push_back(wallet->key_version);
            out.push_back(wallet->algorithm);
            out.insert(out.end(), pending.random, pending.random + 4);
            return response(out);
        }
        if (c.p1 == 0x09) {
            Node* wallet = find_wallet(c.p2);
            if (!wallet) return status(0x6A82);
            pending = PendingTxn{};
            pending.kind = PendingTxn::GreyUnlock;
            pending.wallet = wallet;
            pending.key_id = key_id;
            pending.wallet_type = c.p2;
            pending.terminal_id = terminal;
            pending.seq = wallet->offline_seq;
            pending.random[0] = static_cast<uint8_t>(next_u32() >> 24);
            pending.random[1] = static_cast<uint8_t>(next_u32() >> 24);
            pending.random[2] = static_cast<uint8_t>(next_u32() >> 24);
            pending.random[3] = static_cast<uint8_t>(next_u32() >> 24);
            Bytes out = be32(wallet->balance);
            Bytes oseq = be16(wallet->offline_seq);
            out.insert(out.end(), oseq.begin(), oseq.end());
            Bytes lseq = be16(wallet->online_seq);
            out.insert(out.end(), lseq.begin(), lseq.end());
            out.push_back(wallet->key_version);
            out.push_back(wallet->algorithm);
            out.insert(out.end(), pending.random, pending.random + 4);
            Bytes key = key_material(key_id, Bytes(8, 0), 0x35);
            Bytes random(pending.random, pending.random + 4);
            Bytes mac1(4, 0);
            try {
                Bytes seed;
                Bytes pk = derive_process_key_offline(key, random, wallet->offline_seq, 0);
                (void)pk;
            } catch (...) {
            }
            out.insert(out.end(), mac1.begin(), mac1.end());
            return response(out);
        }
        return status(0x6A86);
    }

    Bytes handle_grey_lock(const Command& c) {
        if (pending.kind != PendingTxn::GreyLock) return status(0x6985);
        if (c.data.size() != 19) return status(0x6700);
        uint32_t txn_seq = read_be32(c.data.data());
        Bytes term_random(c.data.begin() + 4, c.data.begin() + 8);
        Bytes date(c.data.begin() + 8, c.data.begin() + 12);
        Bytes time(c.data.begin() + 12, c.data.begin() + 15);
        Bytes mac1(c.data.begin() + 15, c.data.begin() + 19);
        Bytes key = key_material(pending.key_id, Bytes(8, 0), 0x35);
        Bytes random(pending.random, pending.random + 4);
        Bytes proc;
        try {
            Bytes temp = derive_grey_temp_key(key, random, pending.seq, txn_seq);
            proc = derive_grey_process_key(temp, term_random);
        } catch (...) {
            return status(0x9406);
        }
        try {
            uint8_t type = pending.wallet_type == 1 ? 0x91 : 0x92;
            Bytes msg;
            msg.push_back(type);
            msg.insert(msg.end(), pending.terminal_id.begin(), pending.terminal_id.end());
            msg.insert(msg.end(), date.begin(), date.end());
            msg.insert(msg.end(), time.begin(), time.end());
            Bytes expected = transaction_mac(proc, msg);
            if (expected != mac1) {
                pending = PendingTxn{};
                return status(0x9302);
            }
            pending.process_key = proc;
            pending.grey_seq = txn_seq;
            Bytes gtac = transaction_mac(proc, be32(txn_seq));
            Bytes mac2 = transaction_mac(proc, term_random);
            Bytes out = gtac;
            out.insert(out.end(), mac2.begin(), mac2.end());
            return response(out);
        } catch (...) {
            pending = PendingTxn{};
            return status(0x9302);
        }
    }

    Bytes handle_debit_for_unlock(const Command& c) {
        if (pending.kind != PendingTxn::GreyLock || pending.process_key.size() < 8) {
            return status(0x6985);
        }
        if (c.data.size() != 27) return status(0x6700);
        uint32_t amount = read_be32(c.data.data());
        Bytes gmac(c.data.begin() + 23, c.data.begin() + 27);
        try {
            Bytes expected = transaction_mac(pending.process_key, be32(amount));
            if (expected != gmac) {
                pending = PendingTxn{};
                return status(0x9302);
            }
            if (pending.wallet->balance < amount) {
                pending = PendingTxn{};
                return status(0x9401);
            }
            pending.wallet->balance -= amount;
            pending.wallet->offline_seq++;
            Bytes tac = transaction_mac(pending.process_key, be32(pending.wallet->balance));
            pending = PendingTxn{};
            return response(tac);
        } catch (...) {
            pending = PendingTxn{};
            return status(0x9302);
        }
    }

    Bytes handle_grey_unlock(const Command& c) {
        if (pending.kind != PendingTxn::GreyUnlock) return status(0x6985);
        if (c.data.size() != 15) return status(0x6700);
        uint32_t amount = read_be32(c.data.data());
        Bytes date(c.data.begin() + 4, c.data.begin() + 8);
        Bytes time(c.data.begin() + 8, c.data.begin() + 11);
        Bytes mac2(c.data.begin() + 11, c.data.begin() + 15);
        (void)amount;
        (void)date;
        (void)time;
        (void)mac2;
        // Accept when a valid init state exists (MAC verification not modelled).
        Bytes gtac(4, 0);
        Bytes m2(4, 0);
        Bytes out = gtac;
        out.insert(out.end(), m2.begin(), m2.end());
        pending = PendingTxn{};
        return response(out);
    }

    Bytes handle_get_balance(const Command& c) {
        Node* wallet = find_wallet(c.p2);
        if (!wallet) return status(0x6A82);
        return response(be32(wallet->balance));
    }

    Bytes handle_get_prove(const Command& c) {
        Bytes out(8, 0);
        if (c.data.size() >= 2) {
            uint16_t seq = read_be16(c.data.data());
            out[0] = static_cast<uint8_t>(seq >> 8);
            out[1] = static_cast<uint8_t>(seq & 0xFF);
        }
        return response(out);
    }

    Bytes handle_pin_management(const Command& c) {
        if (c.ins == 0x24 && ((c.cla & 0xF0) == 0x80)) {
            // PIN UNBLOCK 84 24 keyid 00 encrypted_pin||MAC
            if (c.data.size() < 12) return status(0x6700);
            Bytes enc(c.data.begin(), c.data.end() - 4);
            Bytes mac(c.data.end() - 4, c.data.end());
            KeyEntry* line = find_key_of_type(0x36, 0x00, 0x07);
            Bytes key = line ? line->material : Bytes(8, 0);
            if (challenge.size() >= 4 && key.size() >= 8) {
                Bytes expected =
                    command_mac(key, c.cla, c.ins, c.p1, c.p2, static_cast<uint8_t>(c.data.size()),
                                enc, challenge);
                if (expected != mac) return status(0x9302);
            }
            KeyEntry* pin = find_key(c.p1, 0x3A);
            if (!pin) return status(0x6A88);
            try {
                Bytes plain = pboc_decrypt_data(key, enc);
                pin->material = plain;
                pin->tries_left = pin->max_tries;
            } catch (...) {
                return status(0x9302);
            }
            return response({});
        }
        if (c.ins == 0x5E && c.p1 == 0x00) {
            // RELOAD PIN
            if (c.data.size() < 6 || c.data.size() > 10) return status(0x6700);
            Bytes pin(c.data.begin(), c.data.end() - 4);
            Bytes mac(c.data.end() - 4, c.data.end());
            KeyEntry* reload = find_key_of_type(0x38, 0x07, 0x06);
            KeyEntry* target = find_key(c.p2, 0x3A);
            if (!target) return status(0x6A88);
            if (reload && reload->material.size() >= 16) {
                Bytes rk = xor_key_halves(reload->material);
                if (reload_pin_mac(reload->material, pin) != mac) return status(0x9302);
                (void)rk;
            } else if (reload && reload->material.size() == 8) {
                if (reload_pin_mac(reload->material, pin) != mac) return status(0x9302);
            }
            target->material = pin;
            target->tries_left = target->max_tries;
            return response({});
        }
        if (c.ins == 0x5E && c.p1 == 0x01) {
            // CHANGE PIN
            KeyEntry* target = find_key(c.p2, 0x3A);
            if (!target) return status(0x6A88);
            size_t sep = 0;
            for (size_t i = 0; i < c.data.size(); ++i) {
                if (c.data[i] == 0xFF) {
                    sep = i;
                    break;
                }
            }
            if (sep == 0 || sep + 1 >= c.data.size()) return status(0x6700);
            Bytes old_pin(c.data.begin(), c.data.begin() + sep);
            Bytes new_pin(c.data.begin() + sep + 1, c.data.end());
            if (old_pin != target->material) {
                if (target->tries_left > 0) --target->tries_left;
                return status(static_cast<uint16_t>(0x63C0 | target->tries_left));
            }
            target->material = new_pin;
            target->tries_left = target->max_tries;
            return response({});
        }
        return status(0x6A86);
    }

    Bytes handle(const Bytes& raw) {
        Command c;
        try {
            c = parse_command(raw);
        } catch (...) {
            return status(0x6700);
        }
        if (blocked) return status(0x6A81);
        if (c.cla == 0x00) {
            switch (c.ins) {
                case 0x82: return handle_external_auth(c);
                case 0x84: {
                    challenge = random_bytes(c.le.value_or(4) == 0 ? 4 : c.le.value_or(4));
                    if (challenge.size() > 4) challenge.resize(4);
                    return response(challenge);
                }
                case 0x88: return handle_internal_auth(c);
                case 0xA4: return handle_select(c);
                case 0xB0: return handle_read_binary(c);
                case 0xD6:
                case 0xD0: return handle_update_binary(c);
                case 0xB2: return handle_read_record(c);
                case 0xDC:
                case 0xD2: return handle_update_record(c);
                case 0xE2: return handle_append_record(c);
                case 0x20: return handle_verify_pin(c);
                case 0xC0: return response({});
                default: return status(0x6A81);
            }
        }
        if (c.cla == 0x80 || (c.cla & 0xF0) == 0x80 || (c.cla & 0xF0) == 0xE0) {
            switch (c.ins) {
                case 0x0E: return handle_erase_df(c);
                case 0x16: {
                    blocked = true;
                    return response({});
                }
                case 0x18: {
                    blocked = false;
                    return response({});
                }
                case 0x1E: {
                    app_locked = true;
                    return response({});
                }
                case 0x24: return handle_pin_management(c);
                case 0x5E: return handle_pin_management(c);
                case 0xD4: return handle_write_key(c);
                case 0xE0: return handle_create_file(c);
                case 0x50: return handle_initialize(c);
                case 0x52: return handle_credit_for_load(c);
                case 0x54: return handle_debit(c);
                case 0x58: return handle_update_overdraw(c);
                case 0x5A: return handle_get_prove(c);
                case 0x5C: return handle_get_balance(c);
                case 0xDC: return handle_update_record(c);
                case 0x7A: return handle_grey_initialize(c);
                case 0x7C:
                    if (c.p1 == 0x08) return handle_grey_lock(c);
                    if (c.p1 == 0x09) return handle_grey_unlock(c);
                    return status(0x6A86);
                case 0x7E: return handle_debit_for_unlock(c);
                case 0x2C:
                case 0x30:
                case 0x32:
                    return response({});
                default: return status(0x6A81);
            }
        }
        if ((c.cla & 0xF0) == 0x00) {
            // Fall back to standard class commands (e.g. CLA=04 secure messaging).
            switch (c.ins) {
                case 0x20: return handle_verify_pin(c);
                case 0xB0: return handle_read_binary(c);
                case 0xB2: return handle_read_record(c);
                case 0xD6:
                case 0xD0: return handle_update_binary(c);
                case 0xDC:
                case 0xD2: return handle_update_record(c);
                case 0xE2: return handle_append_record(c);
                case 0x5E: return handle_pin_management(c);
                case 0x24: return handle_pin_management(c);
                default: return status(0x6A81);
            }
        }
        return status(0x6E00);
    }
};

MockCard::MockCard() : impl_(std::make_unique<Impl>()) {}
MockCard::~MockCard() = default;

void MockCard::reset() { impl_->reset(); }
void MockCard::install_demo() { impl_->install_demo(); }

ApduTransport MockCard::transport() {
    return [this](const Bytes& command_apdu) { return impl_->handle(command_apdu); };
}

Bytes MockCard::handle(const Bytes& command_apdu) {
    return impl_->handle(command_apdu);
}

uint8_t MockCard::mf_security_state() const { return impl_->challenge.empty() ? 0 : 1; }

uint8_t MockCard::current_dir_security_state() const {
    return impl_->challenge.empty() ? 0 : 1;
}

bool MockCard::card_blocked() const { return impl_->blocked; }
bool MockCard::application_locked() const { return impl_->app_locked; }

uint32_t MockCard::wallet_balance(uint16_t wallet_fid) const {
    if (!impl_->selected) return 0;
    Node* df = const_cast<Impl*>(impl_.get())->current_df();
    for (auto& c : df->children) {
        if (c->fid == wallet_fid && c->is_wallet()) return c->balance;
    }
    // Also search the MF tree for convenience.
    std::vector<Node*> stack;
    stack.push_back(impl_->mf.get());
    while (!stack.empty()) {
        Node* n = stack.back();
        stack.pop_back();
        if (n->fid == wallet_fid && n->is_wallet()) return n->balance;
        for (auto& c : n->children) stack.push_back(c.get());
    }
    return 0;
}

void MockCard::set_random_seed(uint32_t seed) { impl_->rng_state = seed ? seed : 1; }

}  // namespace fmcos
