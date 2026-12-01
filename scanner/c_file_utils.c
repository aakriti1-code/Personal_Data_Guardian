#include "c_file_utils.h"

#include <ctype.h>
#include <math.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>

#ifdef _WIN32
#define pdg_stat _stat64
typedef struct _stat64 pdg_stat_t;
#else
#define pdg_stat stat
typedef struct stat pdg_stat_t;
#endif

#define PDG_CHUNK_SIZE 16384

static PdgFileType detect_magic_type(const unsigned char* header, size_t len, const char* filepath) {
    if (len >= 4 && header[0] == 0x25 && header[1] == 0x50 && header[2] == 0x44 && header[3] == 0x46) {
        return PDG_TYPE_PDF; /* %PDF */
    }
    if (len >= 8 && header[0] == 0x89 && header[1] == 0x50 && header[2] == 0x4E && header[3] == 0x47 &&
        header[4] == 0x0D && header[5] == 0x0A && header[6] == 0x1A && header[7] == 0x0A) {
        return PDG_TYPE_IMAGE_PNG;
    }
    if (len >= 3 && header[0] == 0xFF && header[1] == 0xD8 && header[2] == 0xFF) {
        return PDG_TYPE_IMAGE_JPEG;
    }
    if (len >= 4 && header[0] == 0x50 && header[1] == 0x4B &&
        (header[2] == 0x03 || header[2] == 0x05 || header[2] == 0x07)) {
        return PDG_TYPE_ARCHIVE_OFFICE; /* ZIP / DOCX / XLSX */
    }

    /* Check extension hints for common images/text */
    const char* dot = strrchr(filepath, '.');
    if (dot) {
        if (strcmp(dot, ".png") == 0 || strcmp(dot, ".PNG") == 0) return PDG_TYPE_IMAGE_PNG;
        if (strcmp(dot, ".jpg") == 0 || strcmp(dot, ".jpeg") == 0 ||
            strcmp(dot, ".JPG") == 0 || strcmp(dot, ".JPEG") == 0) return PDG_TYPE_IMAGE_JPEG;
        if (strcmp(dot, ".pdf") == 0 || strcmp(dot, ".PDF") == 0) return PDG_TYPE_PDF;
    }

    if (len == 0) {
        return PDG_TYPE_TEXT;
    }

    size_t printable = 0;
    size_t null_bytes = 0;
    for (size_t i = 0; i < len; ++i) {
        unsigned char c = header[i];
        if (c == 0) null_bytes++;
        if (isprint(c) || c == '\n' || c == '\r' || c == '\t') printable++;
    }
    if (null_bytes == 0 && ((double)printable / (double)len) >= 0.80) {
        return PDG_TYPE_TEXT;
    }
    return PDG_TYPE_BINARY;
}

int pdg_inspect_file(const char* filepath, PdgFileStats* out_stats) {
    if (!filepath || !out_stats) return -1;
    memset(out_stats, 0, sizeof(PdgFileStats));

    pdg_stat_t st;
    if (pdg_stat(filepath, &st) != 0) {
        return -1;
    }

    out_stats->size_bytes = (uint64_t)st.st_size;
    out_stats->modified_epoch = (int64_t)st.st_mtime;

    /* Detect dot-prefixed hidden filename */
    const char* slash1 = strrchr(filepath, '/');
    const char* slash2 = strrchr(filepath, '\\');
    const char* base = filepath;
    if (slash1 && slash2) base = (slash1 > slash2 ? slash1 : slash2) + 1;
    else if (slash1) base = slash1 + 1;
    else if (slash2) base = slash2 + 1;
    out_stats->is_hidden = (base[0] == '.') ? 1 : 0;

    FILE* fp = fopen(filepath, "rb");
    if (!fp) {
        out_stats->is_readable = 0;
        return -1;
    }
    out_stats->is_readable = 1;

    uint64_t hash = 14695981039346656037ULL; /* FNV-1a 64-bit offset basis */
    const uint64_t fnv_prime = 1099511628211ULL;

    uint64_t freq[256];
    memset(freq, 0, sizeof(freq));

    unsigned char buffer[PDG_CHUNK_SIZE];
    unsigned char header[64];
    size_t header_len = 0;
    uint64_t total_read = 0;
    uint64_t printable_count = 0;
    uint32_t lines = 0;

    size_t n;
    while ((n = fread(buffer, 1, sizeof(buffer), fp)) > 0) {
        if (header_len == 0) {
            header_len = n < sizeof(header) ? n : sizeof(header);
            memcpy(header, buffer, header_len);
        }
        for (size_t i = 0; i < n; ++i) {
            unsigned char b = buffer[i];
            hash ^= (uint64_t)b;
            hash *= fnv_prime;
            freq[b]++;
            if (isprint(b) || b == '\n' || b == '\r' || b == '\t') {
                printable_count++;
            }
            if (b == '\n') {
                lines++;
            }
        }
        total_read += (uint64_t)n;
    }
    fclose(fp);

    if (total_read > 0) {
        lines += 1;
        out_stats->printable_ratio = (double)printable_count / (double)total_read;
        double entropy = 0.0;
        for (int i = 0; i < 256; ++i) {
            if (freq[i] > 0) {
                double p = (double)freq[i] / (double)total_read;
                entropy -= p * log2(p);
            }
        }
        out_stats->shannon_entropy = entropy;
    } else {
        out_stats->printable_ratio = 1.0;
        out_stats->shannon_entropy = 0.0;
    }

    out_stats->fnv1a_hash = hash;
    out_stats->line_count = lines;
    out_stats->detected_type = detect_magic_type(header, header_len, filepath);
    return 0;
}

long pdg_read_file_sample(const char* filepath, char* buffer, size_t max_bytes) {
    if (!filepath || !buffer || max_bytes == 0) return -1;
    FILE* fp = fopen(filepath, "rb");
    if (!fp) return -1;

    size_t n = fread(buffer, 1, max_bytes - 1, fp);
    buffer[n] = '\0';
    fclose(fp);
    return (long)n;
}

const char* pdg_file_type_name(PdgFileType type) {
    switch (type) {
        case PDG_TYPE_TEXT: return "text";
        case PDG_TYPE_PDF: return "pdf";
        case PDG_TYPE_IMAGE_PNG: return "png";
        case PDG_TYPE_IMAGE_JPEG: return "jpeg";
        case PDG_TYPE_ARCHIVE_OFFICE: return "archive_office";
        case PDG_TYPE_BINARY: return "binary";
        default: return "unknown";
    }
}
