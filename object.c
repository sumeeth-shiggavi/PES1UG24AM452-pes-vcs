// object.c — Content-addressable object store
//
// Every piece of data (file contents, directory listings, commits) is stored
// as an "object" named by its SHA-256 hash. Objects are stored under
// .pes/objects/XX/YYYYYY... where XX is the first two hex characters of the
// hash (directory sharding).
//
// PROVIDED functions: compute_hash, object_path, object_exists, hash_to_hex, hex_to_hash
// TODO functions:     object_write, object_read

#include "pes.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <openssl/evp.h>

// ─── PROVIDED ────────────────────────────────────────────────────────────────

void hash_to_hex(const ObjectID *id, char *hex_out) {
    for (int i = 0; i < HASH_SIZE; i++) {
        sprintf(hex_out + i * 2, "%02x", id->hash[i]);
    }
    hex_out[HASH_HEX_SIZE] = '\0';
}

int hex_to_hash(const char *hex, ObjectID *id_out) {
    if (strlen(hex) < HASH_HEX_SIZE) return -1;
    for (int i = 0; i < HASH_SIZE; i++) {
        unsigned int byte;
        if (sscanf(hex + i * 2, "%2x", &byte) != 1) return -1;
        id_out->hash[i] = (uint8_t)byte;
    }
    return 0;
}

void compute_hash(const void *data, size_t len, ObjectID *id_out) {
    unsigned int hash_len;
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    EVP_DigestInit_ex(ctx, EVP_sha256(), NULL);
    EVP_DigestUpdate(ctx, data, len);
    EVP_DigestFinal_ex(ctx, id_out->hash, &hash_len);
    EVP_MD_CTX_free(ctx);
}

// Get the filesystem path where an object should be stored.
// Format: .pes/objects/XX/YYYYYYYY...
// The first 2 hex chars form the shard directory; the rest is the filename.
void object_path(const ObjectID *id, char *path_out, size_t path_size) {
    char hex[HASH_HEX_SIZE + 1];
    hash_to_hex(id, hex);
    snprintf(path_out, path_size, "%s/%.2s/%s", OBJECTS_DIR, hex, hex + 2);
}

int object_exists(const ObjectID *id) {
    char path[512];
    object_path(id, path, sizeof(path));
    return access(path, F_OK) == 0;
}

// ─── TODO: Implement these ──────────────────────────────────────────────────

// Write an object to the store.
//
// Object format on disk:
//   "<type> <size>\0<data>"
//   where <type> is "blob", "tree", or "commit"
//   and <size> is the decimal string of the data length
//
// Steps:
//   1. Build the full object: header ("blob 16\0") + data
//   2. Compute SHA-256 hash of the FULL object (header + data)
//   3. Check if object already exists (deduplication) — if so, just return success
//   4. Create shard directory (.pes/objects/XX/) if it doesn't exist
//   5. Write to a temporary file in the same shard directory
//   6. fsync() the temporary file to ensure data reaches disk
//   7. rename() the temp file to the final path (atomic on POSIX)
//   8. Open and fsync() the shard directory to persist the rename
//   9. Store the computed hash in *id_out

// HINTS - Useful syscalls and functions for this phase:
//   - sprintf / snprintf : formatting the header string
//   - compute_hash       : hashing the combined header + data
//   - object_exists      : checking for deduplication
//   - mkdir              : creating the shard directory (use mode 0755)
//   - open, write, close : creating and writing to the temp file
//                          (Use O_CREAT | O_WRONLY | O_TRUNC, mode 0644)
//   - fsync              : flushing the file descriptor to disk
//   - rename             : atomically moving the temp file to the final path
//

//
// Returns 0 on success, -1 on error.
int object_write(ObjectType type, const void *data, size_t len, ObjectID *id_out) {
    char* object_write(const char *type, const void *data, size_t size) {
    // 1. Construct the Git-style header: "<type> <size>\0"
    char header[128];
    int header_len = snprintf(header, sizeof(header), "%s %zu", type, size) + 1; // +1 for the null terminator
    size_t total_size = header_len + size;

    // Combine header and data into a single buffer to hash and write
    unsigned char *full_object = malloc(total_size);
    if (!full_object) return NULL;
    
    memcpy(full_object, header, header_len);
    memcpy(full_object + header_len, data, size);

    // 2. Compute the SHA-256 hash
    unsigned char hash[SHA256_DIGEST_LENGTH];
    SHA256(full_object, total_size, hash);

    // Convert raw hash bytes to a 64-character hex string
    // We allocate dynamically so we can return it to the caller
    char *hex_hash = malloc(65);
    for (int i = 0; i < SHA256_DIGEST_LENGTH; i++) {
        sprintf(hex_hash + (i * 2), "%02x", hash[i]);
    }
    hex_hash[64] = '\0';

    // 3. Setup Directory Sharding (.pes/objects/XX/YYY...)
    char dir_path[256];
    char file_path[256];
    snprintf(dir_path, sizeof(dir_path), ".pes/objects/%.2s", hex_hash); 
    snprintf(file_path, sizeof(file_path), "%s/%s", dir_path, hex_hash + 2); 

    // Create the sharded directory if it doesn't exist (0777 permissions)
    mkdir(".pes", 0777);         // Ensure base exists
    mkdir(".pes/objects", 0777); // Ensure objects exists
    mkdir(dir_path, 0777);       // Ensure shard exists

    // 4. ATOMIC WRITE
    char tmp_path[256];
    snprintf(tmp_path, sizeof(tmp_path), ".pes/objects/tmp_XXXXXX");
    
    int fd = mkstemp(tmp_path); 
    if (fd != -1) {
        write(fd, full_object, total_size);
        close(fd);
        // Rename is atomic on POSIX systems. Safely moves temp file to final destination.
        rename(tmp_path, file_path); 
    } else {
        free(hex_hash);
        hex_hash = NULL; // Failed to create temp file
    }

    free(full_object);
    return hex_hash; 
}
    (void)type; (void)data; (void)len; (void)id_out;
    return -1;
}

// Read an object from the store.
//
// Steps:
//   1. Build the file path from the hash using object_path()
//   2. Open and read the entire file
//   3. Parse the header to extract the type string and size
//   4. Verify integrity: recompute the SHA-256 of the file contents
//      and compare to the expected hash (from *id). Return -1 if mismatch.
//   5. Set *type_out to the parsed ObjectType
//   6. Allocate a buffer, copy the data portion (after the \0), set *data_out and *len_out
//
// HINTS - Useful syscalls and functions for this phase:
//   - object_path        : getting the target file path
//   - fopen, fread, fseek: reading the file into memory
//   - memchr             : safely finding the '\0' separating header and data
//   - strncmp            : parsing the type string ("blob", "tree", "commit")
//   - compute_hash       : re-hashing the read data for integrity verification
//   - memcmp             : comparing the computed hash against the requested hash
//   - malloc, memcpy     : allocating and returning the extracted data
//
// The caller is responsible for calling free(*data_out).
// Returns 0 on success, -1 on error (file not found, corrupt, etc.).
int object_read(const ObjectID *id, ObjectType *type_out, void **data_out, size_t *len_out) {
    void* object_read(const char *hex_hash, char **out_type, size_t *out_size) {
    // 1. Reconstruct the file path from the sharded hash
    char file_path[256];
    snprintf(file_path, sizeof(file_path), ".pes/objects/%.2s/%s", hex_hash, hex_hash + 2);

    // 2. Open and read the entire file into memory
    FILE *f = fopen(file_path, "rb");
    if (!f) return NULL; // Object not found

    fseek(f, 0, SEEK_END);
    long total_size = ftell(f);
    fseek(f, 0, SEEK_SET);

    unsigned char *file_buffer = malloc(total_size);
    if (fread(file_buffer, 1, total_size, f) != (size_t)total_size) {
        free(file_buffer);
        fclose(f);
        return NULL;
    }
    fclose(f);

    // 3. Verify Data Integrity
    unsigned char calc_hash_raw[SHA256_DIGEST_LENGTH];
    SHA256(file_buffer, total_size, calc_hash_raw);
    
    char calc_hex_hash[65];
    for (int i = 0; i < SHA256_DIGEST_LENGTH; i++) {
        sprintf(calc_hex_hash + (i * 2), "%02x", calc_hash_raw[i]);
    }
    
    if (strcmp(hex_hash, calc_hex_hash) != 0) {
        // Integrity check failed! 
        free(file_buffer);
        return NULL; 
    }

    // 4. Parse the header to extract type and size
    char *null_byte_ptr = memchr(file_buffer, '\0', total_size);
    if (!null_byte_ptr) {
        free(file_buffer);
        return NULL; // Invalid format, no null terminator found
    }

    // Allocate memory for the type string and copy it over
    *out_type = malloc(64);
    sscanf((char*)file_buffer, "%s %zu", *out_type, out_size);
    
    // Calculate where the actual data starts
    size_t header_len = (null_byte_ptr - (char*)file_buffer) + 1;
    size_t data_size = total_size - header_len;

    // 5. Extract just the data payload
    void *data = malloc(data_size);
    memcpy(data, null_byte_ptr + 1, data_size);

    free(file_buffer);
    return data; 
}
    (void)id; (void)type_out; (void)data_out; (void)len_out;
    return -1;
}
