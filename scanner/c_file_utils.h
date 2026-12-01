#ifndef C_FILE_UTILS_H
#define C_FILE_UTILS_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    PDG_TYPE_UNKNOWN = 0,
    PDG_TYPE_TEXT,
    PDG_TYPE_PDF,
    PDG_TYPE_IMAGE_PNG,
    PDG_TYPE_IMAGE_JPEG,
    PDG_TYPE_ARCHIVE_OFFICE,
    PDG_TYPE_BINARY
} PdgFileType;

typedef struct {
    uint64_t size_bytes;
    int64_t modified_epoch;
    uint64_t fnv1a_hash;
    double shannon_entropy;
    double printable_ratio;
    PdgFileType detected_type;
    int is_readable;
    int is_hidden;
    uint32_t line_count;
} PdgFileStats;

/**
 * Inspects a file at low level using C buffered I/O:
 * computes size, mtime, magic-byte file type, FNV-1a 64-bit hash,
 * Shannon entropy, printable ASCII ratio, and line count.
 * Returns 0 on success, -1 on error.
 */
int pdg_inspect_file(const char* filepath, PdgFileStats* out_stats);

/**
 * Reads up to max_bytes of text/bytes from filepath into buffer (null-terminated).
 * Returns number of bytes read, or -1 on error.
 */
long pdg_read_file_sample(const char* filepath, char* buffer, size_t max_bytes);

/**
 * Returns human-readable string name for PdgFileType.
 */
const char* pdg_file_type_name(PdgFileType type);

#ifdef __cplusplus
}
#endif

#endif /* C_FILE_UTILS_H */
