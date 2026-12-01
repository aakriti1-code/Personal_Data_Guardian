#ifndef DSA_ENGINE_HPP
#define DSA_ENGINE_HPP

#include <cstdint>
#include <string>
#include <unordered_map>
#include <vector>

namespace pdg {

struct ScannedFileRecord {
    int id = 0;
    std::string path;
    std::string name;
    std::string extension;
    std::string file_type;
    uint64_t size_bytes = 0;
    int64_t modified_epoch = 0;
    std::string content_hash;
    uint64_t simhash = 0;
    double entropy = 0.0;
    double printable_ratio = 0.0;
    uint32_t line_count = 0;
    int keyword_score = 0;
    std::vector<std::string> matched_keywords;
};

/**
 * Custom Hash Table (separate chaining) for O(1) exact duplicate detection
 * keyed by 64-bit FNV-1a content hash string.
 */
class DuplicateHashTable {
public:
    explicit DuplicateHashTable(size_t bucket_count = 1021);
    void insert(const std::string& hash_key, int file_index);
    std::vector<int> lookup(const std::string& hash_key) const;
    std::vector<std::vector<int>> get_duplicate_groups() const;

private:
    struct Entry {
        std::string key;
        std::vector<int> indices;
    };
    std::vector<std::vector<Entry>> buckets_;
    size_t hash_str(const std::string& s) const;
};

/**
 * Custom Trie (Prefix Tree) for fast multi-keyword sensitive term matching.
 */
class KeywordTrie {
public:
    KeywordTrie();
    void insert(const std::string& keyword, int weight);
    std::vector<std::pair<std::string, int>> scan_text(const std::string& text) const;

private:
    struct Node {
        int next[128];
        bool is_end = false;
        int weight = 0;
        std::string word;
        Node();
    };
    std::vector<Node> nodes_;
};

/**
 * Custom Inverted Index mapping normalized keyword -> file indices.
 */
class InvertedIndex {
public:
    void add_document(int file_index, const std::vector<std::string>& keywords);
    std::vector<int> search(const std::string& keyword) const;
    size_t term_count() const { return index_.size(); }

private:
    std::unordered_map<std::string, std::vector<int>> index_;
};

/**
 * Computes a 64-bit SimHash signature over text tokens for near-duplicate detection.
 */
uint64_t compute_simhash(const std::string& text);

/**
 * Returns Hamming distance between two 64-bit SimHash values.
 */
int hamming_distance(uint64_t a, uint64_t b);

/**
 * Custom QuickSort over ScannedFileRecord indices/records by field ("risk", "size", "name").
 */
void quicksort_records(std::vector<ScannedFileRecord>& records, const std::string& sort_by);

/**
 * Custom Max-Heap extraction returning top-K highest keyword-risk records.
 */
std::vector<ScannedFileRecord> top_k_risky(const std::vector<ScannedFileRecord>& records, size_t k);

}  // namespace pdg

#endif  // DSA_ENGINE_HPP
