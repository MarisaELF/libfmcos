#include "fmcos/highlevel.hpp"

#include <algorithm>
#include <cstdio>
#include <sstream>

namespace fmcos {

namespace {

struct ScanStep {
    bool by_name = false;
    Bytes name;
    uint16_t fid = 0;
};

struct ScanNode {
    uint16_t fid = 0;
    std::string type;
    Bytes name;
    Bytes fci;
    std::optional<uint8_t> dir_sfi;
    std::vector<ScanNode> children;
};

struct ScanStats {
    size_t scanned = 0;
    size_t found = 0;
};

struct ScanContext {
    Card& card;
    const DirectoryScanOptions& options;
    ScanStats stats;
};

std::string fid_hex(uint16_t fid) {
    char buf[5];
    std::snprintf(buf, sizeof(buf), "%04X", static_cast<unsigned>(fid));
    return buf;
}

std::string json_escape(std::string_view text) {
    std::string out;
    out.reserve(text.size() + 8);
    for (unsigned char c : text) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[7];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", c);
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
        }
    }
    return out;
}

bool is_printable_ascii(const Bytes& data) {
    for (uint8_t c : data) {
        if (c < 0x20 || c > 0x7E) return false;
    }
    return true;
}

void write_indent(std::ostringstream& out, int indent) {
    for (int i = 0; i < indent; ++i) out << "  ";
}

void write_node(std::ostringstream& out, const ScanNode& node, int indent) {
    write_indent(out, indent);
    out << "{\n";
    write_indent(out, indent + 1);
    out << "\"fid\": \"" << fid_hex(node.fid) << "\",\n";
    write_indent(out, indent + 1);
    out << "\"type\": \"" << json_escape(node.type) << "\"";
    if (!node.name.empty()) {
        out << ",\n";
        write_indent(out, indent + 1);
        out << "\"name_hex\": \"" << to_hex(node.name) << "\"";
        if (is_printable_ascii(node.name)) {
            out << ",\n";
            write_indent(out, indent + 1);
            out << "\"name\": \"" << json_escape(bytes_to_string(node.name)) << "\"";
        }
    }
    if (node.dir_sfi.has_value()) {
        out << ",\n";
        write_indent(out, indent + 1);
        out << "\"dir_sfi\": " << static_cast<unsigned>(*node.dir_sfi);
    }
    if (!node.fci.empty()) {
        out << ",\n";
        write_indent(out, indent + 1);
        out << "\"fci\": \"" << to_hex(node.fci) << "\"";
    }
    if (!node.children.empty()) {
        out << ",\n";
        write_indent(out, indent + 1);
        out << "\"children\": [\n";
        for (size_t i = 0; i < node.children.size(); ++i) {
            write_node(out, node.children[i], indent + 2);
            if (i + 1 != node.children.size()) out << ",";
            out << "\n";
        }
        write_indent(out, indent + 1);
        out << "]\n";
    } else {
        out << "\n";
    }
    write_indent(out, indent);
    out << "}";
}

bool restore_path(Card& card, const std::vector<ScanStep>& path) {
    SelectResponse r = select_mf(card);
    if (!r.ok()) return false;
    for (const auto& step : path) {
        if (step.by_name) {
            r = select_by_name(card, step.name);
        } else {
            r = select_file_id(card, step.fid);
        }
        if (!r.ok()) return false;
    }
    return true;
}

void enumerate_children(ScanContext& ctx, std::vector<ScanStep>& path, std::vector<ScanNode>& out,
                        size_t depth) {
    auto handle_fid = [&](uint16_t fid) {
        if (fid == 0x3F00) return;  // MF is selectable from anywhere; never a child entry.
        SelectResponse sel = select_file_id(ctx.card, fid);
        ++ctx.stats.scanned;
        if (!sel.ok()) return;

        ScanNode node;
        node.fid = fid;
        node.type = sel.has_fci ? "DF" : "EF";
        node.name = sel.df_name;
        node.fci = sel.fci;
        node.dir_sfi = sel.dir_sfi;
        ++ctx.stats.found;

        if (sel.has_fci && ctx.options.recursive && depth < ctx.options.max_depth) {
            path.push_back(ScanStep{false, {}, fid});
            enumerate_children(ctx, path, node.children, depth + 1);
            path.pop_back();
        }
        // Return to the directory containing this candidate before probing the next FID.
        restore_path(ctx.card, path);
        out.push_back(std::move(node));
    };

    if (!ctx.options.explicit_fids.empty()) {
        for (uint16_t fid : ctx.options.explicit_fids) handle_fid(fid);
    } else {
        for (uint32_t fid = ctx.options.fid_range_begin; fid <= ctx.options.fid_range_end; ++fid) {
            handle_fid(static_cast<uint16_t>(fid));
            if (fid == 0xFFFF) break;
        }
    }
}

std::string error_json(const std::string& message, uint16_t sw = 0, bool has_sw = false) {
    std::ostringstream out;
    out << "{\n  \"ok\": false,\n  \"error\": \"" << json_escape(message) << "\"";
    if (has_sw) {
        char buf[8];
        std::snprintf(buf, sizeof(buf), "%04X", static_cast<unsigned>(sw));
        out << ",\n  \"sw\": \"" << buf << "\"";
    }
    out << "\n}\n";
    return out.str();
}

}  // namespace

std::string scan_files_json(Card& card, const DirectoryScanOptions& options) {
    if (options.start_by_name && options.start_name.empty()) {
        return error_json("start_by_name is true but start_name is empty");
    }
    std::vector<ScanStep> base_path;
    SelectResponse start_resp = select_mf(card);
    if (!start_resp.ok()) {
        return error_json("cannot select MF: " + status_word_name(start_resp.sw()), start_resp.sw(),
                          true);
    }

    ScanNode root;
    root.fid = options.start_fid;
    root.type = "DF";
    bool start_ok = true;
    if (options.start_by_name) {
        start_resp = select_by_name(card, options.start_name);
        if (!start_resp.ok()) {
            return error_json("cannot select starting DF by name: " +
                                  status_word_name(start_resp.sw()),
                              start_resp.sw(), true);
        }
        base_path.push_back(ScanStep{true, options.start_name, options.start_fid});
        root.fid = options.start_fid;
        root.type = start_resp.has_fci ? "DF" : "EF";
        root.name = start_resp.df_name.empty() ? options.start_name : start_resp.df_name;
        root.fci = start_resp.fci;
        root.dir_sfi = start_resp.dir_sfi;
        if (!start_resp.has_fci) start_ok = false;
    } else if (options.start_fid != 0x3F00) {
        start_resp = select_file_id(card, options.start_fid);
        if (!start_resp.ok()) {
            return error_json("cannot select starting file: " + status_word_name(start_resp.sw()),
                              start_resp.sw(), true);
        }
        base_path.push_back(ScanStep{false, {}, options.start_fid});
        root.type = start_resp.has_fci ? "DF" : "EF";
        root.name = start_resp.df_name;
        root.fci = start_resp.fci;
        root.dir_sfi = start_resp.dir_sfi;
        if (!start_resp.has_fci) start_ok = false;
    } else {
        // Already at MF; use its FCI from the initial SELECT MF.
        root.type = "DF";
        root.name = start_resp.df_name;
        root.fci = start_resp.fci;
        root.dir_sfi = start_resp.dir_sfi;
    }

    ScanContext ctx{card, options, {}};
    ctx.stats.found = 1;  // root itself

    if (root.type == "DF") {
        std::vector<ScanStep> path = base_path;
        enumerate_children(ctx, path, root.children, 0);
    }
    (void)start_ok;

    restore_path(card, base_path);

    std::ostringstream out;
    out << "{\n";
    out << "  \"ok\": true,\n";
    out << "  \"recursive\": " << (options.recursive ? "true" : "false") << ",\n";
    out << "  \"max_depth\": " << options.max_depth << ",\n";
    if (!options.explicit_fids.empty()) {
        out << "  \"candidate_fids\": [";
        for (size_t i = 0; i < options.explicit_fids.size(); ++i) {
            if (i) out << ", ";
            out << "\"" << fid_hex(options.explicit_fids[i]) << "\"";
        }
        out << "],\n";
    } else {
        out << "  \"fid_range\": [\"" << fid_hex(options.fid_range_begin) << "\", \""
            << fid_hex(options.fid_range_end) << "\"],\n";
    }
    out << "  \"scanned\": " << ctx.stats.scanned << ",\n";
    out << "  \"found\": " << ctx.stats.found << ",\n";
    out << "  \"tree\": ";
    write_node(out, root, 0);
    out << "\n}\n";
    return out.str();
}

std::string scan_files_json(Card& card, uint16_t start_fid, bool recursive) {
    DirectoryScanOptions options;
    options.start_fid = start_fid;
    options.recursive = recursive;
    return scan_files_json(card, options);
}

std::string scan_files_json(Card& card, const Bytes& start_name, bool recursive) {
    DirectoryScanOptions options;
    options.start_by_name = true;
    options.start_name = start_name;
    options.recursive = recursive;
    return scan_files_json(card, options);
}

}  // namespace fmcos
