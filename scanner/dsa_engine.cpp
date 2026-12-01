#include "dsa_engine.hpp"

#include <algorithm>
#include <cctype>
#include <sstream>
#include <unordered_set>

namespace pdg {

DuplicateHashTable::DuplicateHashTable(size_t bucket_count)
    : buckets_(bucket_count > 0 ? bucket_count : 1021) {}

size_t DuplicateHashTable::hash_str(const std::string& s) const {
    size_t h = 5381;
    for (unsigned char c : s) {
        h = ((h << 5) + h) + c;
    }
    return h % buckets_.size();
}

void DuplicateHashTable::insert(const std::string& hash_key, int file_index) {
    size_t idx = hash_str(hash_key);
    for (auto& entry : buckets_[idx]) {
        if (entry.key == hash_key) {
            entry.indices.push_back(file_index);
            return;
        }
    }
    buckets_[idx].push_back(Entry{hash_key, {file_index}});
}

std::vector<int> DuplicateHashTable::lookup(const std::string& hash_key) const {
    size_t idx = hash_str(hash_key);
    for (const auto& entry : buckets_[idx]) {
        if (entry.key == hash_key) {
            return entry.indices;
        }
    }
    return {};
}

std::vector<std::vector<int>> DuplicateHashTable::get_duplicate_groups() const {
    std::vector<std::vector<int>> groups;
    for (const auto& bucket : buckets_) {
        for (const auto& entry : bucket) {
            if (entry.indices.size() > 1) {
                groups.push_back(entry.indices);
            }
        }
    }
    return groups;
}

KeywordTrie::Node::Node() {
    std::fill(std::begin(next), std::end(next), -1);
}

KeywordTrie::KeywordTrie() {
    nodes_.emplace_back();
}

void KeywordTrie::insert(const std::string& keyword, int weight) {
    int cur = 0;
    for (unsigned char raw : keyword) {
        unsigned char c = static_cast<unsigned char>(std::tolower(raw));
        if (c >= 128) continue;
        if (nodes_[cur].next[c] == -1) {
            nodes_[cur].next[c] = static_cast<int>(nodes_.size());
            nodes_.emplace_back();
        }
        cur = nodes_[cur].next[c];
    }
    nodes_[cur].is_end = true;
    nodes_[cur].weight = weight;
    nodes_[cur].word = keyword;
}

std::vector<std::pair<std::string, int>> KeywordTrie::scan_text(const std::string& text) const {
    std::vector<std::pair<std::string, int>> hits;
    std::unordered_set<std::string> seen;

    const size_t n = text.size();
    for (size_t i = 0; i < n; ++i) {
        // Check word boundary before starting match when alphanumeric
        if (i > 0 && std::isalnum(static_cast<unsigned char>(text[i - 1]))) {
            continue;
        }
        int cur = 0;
        for (size_t j = i; j < n; ++j) {
            unsigned char c = static_cast<unsigned char>(std::tolower(static_cast<unsigned char>(text[j])));
            if (c >= 128) break;
            int nxt = nodes_[cur].next[c];
            if (nxt == -1) break;
            cur = nxt;
            if (nodes_[cur].is_end) {
                bool end_boundary = (j + 1 == n) || !std::isalnum(static_cast<unsigned char>(text[j + 1]));
                if (end_boundary && seen.find(nodes_[cur].word) == seen.end()) {
                    seen.insert(nodes_[cur].word);
                    hits.emplace_back(nodes_[cur].word, nodes_[cur].weight);
                }
            }
        }
    }
    return hits;
}

void InvertedIndex::add_document(int file_index, const std::vector<std::string>& keywords) {
    for (const auto& kw : keywords) {
        std::string norm;
        for (unsigned char c : kw) {
            norm.push_back(static_cast<char>(std::tolower(c)));
        }
        auto& vec = index_[norm];
        if (vec.empty() || vec.back() != file_index) {
            vec.push_back(file_index);
        }
    }
}

std::vector<int> InvertedIndex::search(const std::string& keyword) const {
    std::string norm;
    for (unsigned char c : keyword) {
        norm.push_back(static_cast<char>(std::tolower(c)));
    }
    auto it = index_.find(norm);
    if (it == index_.end()) return {};
    return it->second;
}

static uint64_t fnv1a_token(const std::string& token) {
    uint64_t h = 14695981039346656037ULL;
    for (unsigned char c : token) {
        h ^= c;
        h *= 1099511628211ULL;
    }
    return h;
}

uint64_t compute_simhash(const std::string& text) {
    int bits[64] = {0};
    std::string token;
    for (unsigned char raw : text) {
        if (std::isalnum(raw)) {
            token.push_back(static_cast<char>(std::tolower(raw)));
        } else if (!token.empty()) {
            uint64_t th = fnv1a_token(token);
            for (int b = 0; b < 64; ++b) {
                bits[b] += ((th >> b) & 1ULL) ? 1 : -1;
            }
            token.clear();
        }
    }
    if (!token.empty()) {
        uint64_t th = fnv1a_token(token);
        for (int b = 0; b < 64; ++b) {
            bits[b] += ((th >> b) & 1ULL) ? 1 : -1;
        }
    }

    uint64_t sig = 0;
    for (int b = 0; b < 64; ++b) {
        if (bits[b] > 0) sig |= (1ULL << b);
    }
    return sig;
}

int hamming_distance(uint64_t a, uint64_t b) {
    uint64_t x = a ^ b;
    int dist = 0;
    while (x) {
        x &= (x - 1);
        dist++;
    }
    return dist;
}

static bool compare_records(const ScannedFileRecord& a, const ScannedFileRecord& b, const std::string& sort_by) {
    if (sort_by == "size") {
        if (a.size_bytes != b.size_bytes) return a.size_bytes > b.size_bytes;
        return a.name < b.name;
    }
    if (sort_by == "name") {
        return a.name < b.name;
    }
    // Default: "risk" descending
    if (a.keyword_score != b.keyword_score) return a.keyword_score > b.keyword_score;
    return a.size_bytes > b.size_bytes;
}

static void quicksort_impl(std::vector<ScannedFileRecord>& arr, int low, int high, const std::string& sort_by) {
    if (low >= high) return;
    int mid = low + (high - low) / 2;
    ScannedFileRecord pivot = arr[mid];
    int i = low;
    int j = high;
    while (i <= j) {
        while (compare_records(arr[i], pivot, sort_by)) i++;
        while (compare_records(pivot, arr[j], sort_by)) j--;
        if (i <= j) {
            std::swap(arr[i], arr[j]);
            i++;
            j--;
        }
    }
    if (low < j) quicksort_impl(arr, low, j, sort_by);
    if (i < high) quicksort_impl(arr, i, high, sort_by);
}

void quicksort_records(std::vector<ScannedFileRecord>& records, const std::string& sort_by) {
    if (records.size() <= 1) return;
    quicksort_impl(records, 0, static_cast<int>(records.size()) - 1, sort_by);
}

std::vector<ScannedFileRecord> top_k_risky(const std::vector<ScannedFileRecord>& records, size_t k) {
    if (k == 0 || records.empty()) return {};
    std::vector<ScannedFileRecord> heap = records;
    auto heap_cmp = [](const ScannedFileRecord& a, const ScannedFileRecord& b) {
        if (a.keyword_score != b.keyword_score) return a.keyword_score < b.keyword_score;
        return a.size_bytes < b.size_bytes;
    };
    std::make_heap(heap.begin(), heap.end(), heap_cmp);
    std::vector<ScannedFileRecord> top;
    size_t count = std::min(k, heap.size());
    for (size_t i = 0; i < count; ++i) {
        std::pop_heap(heap.begin(), heap.end() - i, heap_cmp);
        top.push_back(heap[heap.size() - 1 - i]);
    }
    return top;
}

}  // namespace pdg
