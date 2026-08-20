#ifndef STDK_SYSTEM_LIBARCHIVE_H
#define STDK_SYSTEM_LIBARCHIVE_H

#include <stddef.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

#define ARCHIVE_OK  0
#define ARCHIVE_EOF 1

#define AE_IFREG 0100000
#define AE_IFDIR 0040000

struct archive;
struct archive_entry;

typedef int archive_open_callback(struct archive *, void *);
typedef ssize_t archive_write_callback(struct archive *, void *, const void *,
				       size_t);
typedef int archive_close_callback(struct archive *, void *);

struct archive *archive_read_new(void);
int archive_read_support_filter_all(struct archive *);
int archive_read_support_format_7zip(struct archive *);
int archive_read_open_memory(struct archive *, const void *, size_t);
int archive_read_next_header(struct archive *, struct archive_entry **);
ssize_t archive_read_data(struct archive *, void *, size_t);
int archive_read_close(struct archive *);
int archive_read_free(struct archive *);

const char *archive_entry_pathname_utf8(struct archive_entry *);
long long archive_entry_size(struct archive_entry *);
mode_t archive_entry_filetype(struct archive_entry *);
int archive_entry_is_encrypted(struct archive_entry *);

int archive_errno(struct archive *);
const char *archive_error_string(struct archive *);

struct archive *archive_write_new(void);
int archive_write_set_format_7zip(struct archive *);
int archive_write_set_options(struct archive *, const char *);
int archive_write_set_bytes_in_last_block(struct archive *, int);
int archive_write_open(struct archive *, void *, archive_open_callback *,
		       archive_write_callback *, archive_close_callback *);
int archive_write_header(struct archive *, struct archive_entry *);
ssize_t archive_write_data(struct archive *, const void *, size_t);
int archive_write_finish_entry(struct archive *);
int archive_write_close(struct archive *);
int archive_write_free(struct archive *);

struct archive_entry *archive_entry_new(void);
void archive_entry_free(struct archive_entry *);
void archive_entry_set_pathname(struct archive_entry *, const char *);
void archive_entry_set_filetype(struct archive_entry *, mode_t);
void archive_entry_set_perm(struct archive_entry *, mode_t);
void archive_entry_set_size(struct archive_entry *, long long);

int archive_version_number(void);

#ifdef __cplusplus
}
#endif

#endif
