#include "c_file_utils.h"
#include "dsa_engine.hpp"

#include <chrono>
#include <filesystem>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

namespace fs = std::filesystem;

static std::string to_hex64(uint64_t v) {
    std::ostringstream oss;
    oss << std::hex << std::setw(16) << std::setfill('0') << v;
    return oss.str();
}

static std::string json_escape(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (unsigned char c : s) {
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
                    char buf[8];
                    snprintf(buf, sizeof(buf), "\\u%04x", c);
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
        }
    }
    return out;
}

static void init_sensitive_trie(pdg::KeywordTrie& trie) {
    const std::vector<std::pair<std::string, int>> terms = {
        {"aadhaar", 25}, {"aadhar", 25}, {"uidai", 20},
        {"pan card", 25}, {"permanent account number", 25},
        {"passport", 22}, {"driving license", 18}, {"voter id", 18},
        {"credit card", 25}, {"debit card", 25}, {"cvv", 30}, {"pin", 15},
        {"bank account", 22}, {"ifsc", 20}, {"iban", 20}, {"swift", 15},
        {"password", 28}, {"passwd", 28}, {"secret", 20}, {"api_key", 28},
        {"private_key", 30}, {"token", 15}, {"otp", 18}, {"confidential", 20},
        {"salary", 15}, {"income tax", 18}, {"kyc", 18}, {"ssn", 25},
        {"medical", 14}, {"dob", 10}, {"phone", 8}, {"email", 8}
    };
    for (const auto& t : terms) {
        trie.insert(t.first, t.second);
    }
}

static void collect_paths(const fs::path& target, std::vector<fs::path>& out_files) {
    std::error_code ec;
    if (fs::is_regular_file(target, ec)) {
        out_files.push_back(target);
        return;
    }
    if (!fs::is_directory(target, ec)) {
        return;
    }
    for (fs::recursive_directory_iterator it(target, fs::directory_options::skip_permission_denied, ec), end;
         it != end; it.increment(ec)) {
        if (ec) continue;
        const std::string fname = it->path().filename().string();
        if (it->is_directory(ec)) {
            if (fname == "node_modules" || fname == ".git" || fname == "__pycache__" || fname == "build") {
                it.disable_recursion_pending();
            }
            continue;
        }
        if (it->is_regular_file(ec)) {
            out_files.push_back(it->path());
        }
    }
}

int main(int argc, char* argv[]) {
    if (argc < 2) {
        std::cerr << "Usage: pdg_scanner <file_or_directory> [--sort risk|size|name] [--search keyword]\n";
        return 1;
    }

    std::string target_path = argv[1];
    std::string sort_by = "risk";
    std::string search_kw;

    for (int i = 2; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "--sort" && i + 1 < argc) {
            sort_by = argv[++i];
        } else if (arg == "--search" && i + 1 < argc) {
            search_kw = argv[++i];
        }
    }

    auto t_start = std::chrono::steady_clock::now();

    std::vector<fs::path> file_paths;
    collect_paths(fs::path(target_path), file_paths);

    pdg::KeywordTrie trie;
    init_sensitive_trie(trie);
    pdg::DuplicateHashTable dup_table;
    pdg::InvertedIndex inv_index;

    std::vector<pdg::ScannedFileRecord> records;
    records.reserve(file_paths.size());

    const size_t SAMPLE_LIMIT = 262144; // 256 KB low-level read buffer per file
    std::vector<char> read_buf(SAMPLE_LIMIT);

    for (size_t idx = 0; idx < file_paths.size(); ++idx) {
        const fs::path& p = file_paths[idx];
        std::string p_str = p.string();

        PdgFileStats st;
        if (pdg_inspect_file(p_str.c_str(), &st) != 0) {
            continue;
        }

        pdg::ScannedFileRecord rec;
        rec.id = static_cast<int>(records.size());
        rec.path = p_str;
        rec.name = p.filename().string();
        rec.extension = p.extension().string();
        rec.file_type = pdg_file_type_name(st.detected_type);
        rec.size_bytes = st.size_bytes;
        rec.modified_epoch = st.modified_epoch;
        rec.content_hash = to_hex64(st.fnv1a_hash);
        rec.entropy = st.shannon_entropy;
        rec.printable_ratio = st.printable_ratio;
        rec.line_count = st.line_count;

        long n_read = pdg_read_file_sample(p_str.c_str(), read_buf.data(), SAMPLE_LIMIT);
        if (n_read > 0 && (st.detected_type == PDG_TYPE_TEXT || st.detected_type == PDG_TYPE_PDF)) {
            std::string sample(read_buf.data(), static_cast<size_t>(n_read));
            rec.simhash = pdg::compute_simhash(sample);
            auto hits = trie.scan_text(sample);
            for (const auto& h : hits) {
                rec.matched_keywords.push_back(h.first);
                rec.keyword_score += h.second;
            }
            // High entropy heuristic (possible keys/secrets)
            if (st.shannon_entropy > 4.9 && st.size_bytes < 1048576 && st.detected_type == PDG_TYPE_TEXT) {
                rec.keyword_score += 12;
            }
        } else {
            rec.simhash = st.fnv1a_hash;
        }

        dup_table.insert(rec.content_hash, rec.id);
        inv_index.add_document(rec.id, rec.matched_keywords);
        records.push_back(std::move(rec));
    }

    // Exact duplicate groups via Hash Table
    auto exact_dups = dup_table.get_duplicate_groups();

    // Near-duplicate detection via SimHash + Hamming distance (threshold <= 6 bits)
    struct NearPair { int a; int b; int distance; };
    std::vector<NearPair> near_dups;
    for (size_t i = 0; i < records.size(); ++i) {
        if (records[i].file_type != "text" || records[i].size_bytes == 0) continue;
        for (size_t j = i + 1; j < records.size(); ++j) {
            if (records[j].file_type != "text" || records[j].size_bytes == 0) continue;
            if (records[i].content_hash == records[j].content_hash) continue;
            int dist = pdg::hamming_distance(records[i].simhash, records[j].simhash);
            if (dist <= 6) {
                near_dups.push_back({records[i].id, records[j].id, dist});
            }
        }
    }

    // Search via Inverted Index if requested
    std::vector<int> search_hits;
    if (!search_kw.empty()) {
        search_hits = inv_index.search(search_kw);
    }

    // Top-5 risky via Max-Heap before sorting
    auto top_risky = pdg::top_k_risky(records, 5);

    // QuickSort records
    std::vector<pdg::ScannedFileRecord> sorted_records = records;
    pdg::quicksort_records(sorted_records, sort_by);

    auto t_end = std::chrono::steady_clock::now();
    auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(t_end - t_start).count();

    // Emit structured JSON
    std::cout << "{\n";
    std::cout << "  \"scanner\": \"C/C++ File Scanner + DSA Engine\",\n";
    std::cout << "  \"target\": \"" << json_escape(target_path) << "\",\n";
    std::cout << "  \"total_files\": " << sorted_records.size() << ",\n";
    std::cout << "  \"indexed_terms\": " << inv_index.term_count() << ",\n";
    std::cout << "  \"scan_duration_ms\": " << elapsed_ms << ",\n";

    std::cout << "  \"exact_duplicate_groups\": [";
    for (size_t g = 0; g < exact_dups.size(); ++g) {
        if (g > 0) std::cout << ", ";
        std::cout << "[";
        for (size_t idx = 0; idx < exact_dups[g].size(); ++idx) {
            if (idx > 0) std::cout << ", ";
            std::cout << "\"" << json_escape(records[exact_dups[g][idx]].path) << "\"";
        }
        std::cout << "]";
    }
    std::cout << "],\n";

    std::cout << "  \"near_duplicate_pairs\": [";
    for (size_t p = 0; p < near_dups.size(); ++p) {
        if (p > 0) std::cout << ", ";
        std::cout << "{\"file_a\": \"" << json_escape(records[near_dups[p].a].path)
                  << "\", \"file_b\": \"" << json_escape(records[near_dups[p].b].path)
                  << "\", \"hamming_distance\": " << near_dups[p].distance << "}";
    }
    std::cout << "],\n";

    std::cout << "  \"top_risky_files\": [";
    for (size_t i = 0; i < top_risky.size(); ++i) {
        if (i > 0) std::cout << ", ";
        std::cout << "{\"name\": \"" << json_escape(top_risky[i].name)
                  << "\", \"path\": \"" << json_escape(top_risky[i].path)
                  << "\", \"keyword_score\": " << top_risky[i].keyword_score << "}";
    }
    std::cout << "],\n";

    if (!search_kw.empty()) {
        std::cout << "  \"search_query\": \"" << json_escape(search_kw) << "\",\n";
        std::cout << "  \"search_matches\": [";
        for (size_t i = 0; i < search_hits.size(); ++i) {
            if (i > 0) std::cout << ", ";
            std::cout << "\"" << json_escape(records[search_hits[i]].path) << "\"";
        }
        std::cout << "],\n";
    }

    std::cout << "  \"files\": [\n";
    for (size_t i = 0; i < sorted_records.size(); ++i) {
        const auto& r = sorted_records[i];
        std::cout << "    {"
                  << "\"path\": \"" << json_escape(r.path) << "\", "
                  << "\"name\": \"" << json_escape(r.name) << "\", "
                  << "\"extension\": \"" << json_escape(r.extension) << "\", "
                  << "\"file_type\": \"" << json_escape(r.file_type) << "\", "
                  << "\"size_bytes\": " << r.size_bytes << ", "
                  << "\"modified_epoch\": " << r.modified_epoch << ", "
                  << "\"content_hash\": \"" << r.content_hash << "\", "
                  << "\"simhash\": \"" << to_hex64(r.simhash) << "\", "
                  << std::fixed << std::setprecision(4)
                  << "\"entropy\": " << r.entropy << ", "
                  << "\"printable_ratio\": " << r.printable_ratio << ", "
                  << "\"line_count\": " << r.line_count << ", "
                  << "\"keyword_score\": " << r.keyword_score << ", "
                  << "\"matched_keywords\": [";
        for (size_t k = 0; k < r.matched_keywords.size(); ++k) {
            if (k > 0) std::cout << ", ";
            std::cout << "\"" << json_escape(r.matched_keywords[k]) << "\"";
        }
        std::cout << "]}";
        if (i + 1 < sorted_records.size()) std::cout << ",";
        std::cout << "\n";
    }
    std::cout << "  ]\n";
    std::cout << "}\n";

    return 0;
}
