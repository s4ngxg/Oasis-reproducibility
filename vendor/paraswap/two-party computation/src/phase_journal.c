#define _GNU_SOURCE
#include "phase_journal.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

#define HEADER_SIZE 68u
#define MAX_BYTES (64u * 1024u * 1024u)

static void encode64(uint8_t *p, uint64_t value) {
  for (unsigned i = 0; i < 8; ++i) p[7-i] = (uint8_t)(value >> (8*i));
}
static uint64_t decode64(const uint8_t *p) {
  uint64_t value = 0;
  for (unsigned i = 0; i < 8; ++i) value = (value << 8) | p[i];
  return value;
}
static int transfer(int fd, uint8_t *data, size_t size, int writing) {
  while (size) {
    ssize_t n = writing ? write(fd, data, size) : read(fd, data, size);
    if (n < 0 && errno == EINTR) continue;
    if (n <= 0) return -1;
    data += n; size -= (size_t)n;
  }
  return 0;
}
static void filename(char out[90], const uint8_t sid[32], uint32_t phase) {
  for (unsigned i = 0; i < 32; ++i) sprintf(out + 2*i, "%02x", sid[i]);
  snprintf(out + 64, 26, "-%08x.phase", phase);
}
int phase_journal_open(const char *directory) {
  struct stat st;
  if (!directory || !*directory) return -1;
  if (mkdir(directory, 0700) && errno != EEXIST) return -1;
  int fd = open(directory, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  if (fd < 0) return -1;
  if (fstat(fd, &st) || st.st_uid != geteuid() || (st.st_mode & 0077) ||
      flock(fd, LOCK_EX | LOCK_NB)) { close(fd); return -1; }
  /* Expired campaign namespaces remain retired after secret records are
   * pruned; they must never be reopened as fresh nonce state. */
  if (fstatat(fd, ".retired", &st, AT_SYMLINK_NOFOLLOW) == 0 || errno != ENOENT) {
    close(fd); return -1;
  }
  return fd;
}
void phase_journal_close(int fd) { if (fd >= 0) close(fd); }

static int read_record(int dir, const uint8_t sid[32], uint32_t phase,
                       uint8_t **data, size_t *size) {
  char name[90]; struct stat st;
  filename(name, sid, phase);
  int fd = openat(dir, name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
  if (fd < 0) {
    if (errno != ENOENT) return -1;
    char pending[128];
    snprintf(pending, sizeof(pending), "%s.pending", name);
    /* Interrupted publication is uncertain state, never an unused namespace. */
    if (fstatat(dir, pending, &st, AT_SYMLINK_NOFOLLOW) == 0) return -1;
    return errno == ENOENT ? 0 : -1;
  }
  if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_uid != geteuid() ||
      (st.st_mode & 0077) || st.st_nlink != 1 || st.st_size < HEADER_SIZE ||
      (uint64_t)st.st_size > HEADER_SIZE + 2ull * MAX_BYTES) { close(fd); return -1; }
  *size = (size_t)st.st_size;
  *data = malloc(*size);
  if (!*data) { close(fd); return -1; }
  int status = transfer(fd, *data, *size, 0);
  close(fd);
  const uint8_t *p = *data;
  if (status || memcmp(p, "OASISPH1", 8) || memcmp(p+8, sid, 32) ||
      decode64(p+40) != phase || decode64(p+56) > MAX_BYTES ||
      ((uint32_t)p[64]<<24 | (uint32_t)p[65]<<16 | (uint32_t)p[66]<<8 | p[67]) > MAX_BYTES ||
      *size != HEADER_SIZE + decode64(p+56) +
        ((uint32_t)p[64]<<24 | (uint32_t)p[65]<<16 | (uint32_t)p[66]<<8 | p[67])) {
    explicit_bzero(*data, *size); free(*data); *data = NULL; return -1;
  }
  return 1;
}

int phase_journal_load(int dir, const uint8_t sid[32], uint32_t phase,
                       uint64_t now, const uint8_t *request, size_t request_size,
                       uint8_t **state, size_t *state_size) {
  if (!sid || !state || !state_size || (request_size && !request)) return -1;
  *state = NULL; *state_size = 0;
  uint8_t *data = NULL; size_t size = 0;
  int result = read_record(dir, sid, phase, &data, &size);
  if (result != 1) return result;
  if (decode64(data+48) <= now || decode64(data+56) != request_size ||
      (request_size && memcmp(data+HEADER_SIZE, request, request_size))) {
    result = -1;
  } else if (fsync(dir) != 0) {
    /* Visibility after rename does not imply a successful directory sync. */
    result = -1;
  } else {
    *state_size = size - HEADER_SIZE - request_size;
    *state = malloc(*state_size ? *state_size : 1);
    if (!*state) result = -1;
    else memcpy(*state, data + HEADER_SIZE + request_size, *state_size);
  }
  explicit_bzero(data, size); free(data);
  return result;
}

int phase_journal_store(int dir, const uint8_t sid[32], uint32_t phase,
                        uint64_t expiry, const uint8_t *request, size_t request_size,
                        const uint8_t *state, size_t state_size) {
  if (!sid || !expiry || request_size > MAX_BYTES || state_size > MAX_BYTES ||
      (request_size && !request) || (state_size && !state)) return -1;
  size_t size = HEADER_SIZE + request_size + state_size;
  uint8_t *data = calloc(1, size);
  if (!data) return -1;
  memcpy(data, "OASISPH1", 8); memcpy(data+8, sid, 32);
  encode64(data+40, phase); encode64(data+48, expiry); encode64(data+56, request_size);
  for (unsigned i = 0; i < 4; ++i) data[67-i] = (uint8_t)(state_size >> (8*i));
  if (request_size) memcpy(data+HEADER_SIZE, request, request_size);
  if (state_size) memcpy(data+HEADER_SIZE+request_size, state, state_size);
  uint8_t *old = NULL; size_t old_size = 0;
  int found = read_record(dir, sid, phase, &old, &old_size), result = -1;
  if (found) {
    if (found == 1 && old_size == size && !memcmp(old, data, size)) {
      /* A previous publication may have renamed the record successfully but
       * failed its directory fsync.  Repeat the directory sync on an exact
       * retry before acknowledging durable state to the caller. */
      result = fsync(dir) == 0 ? 0 : -1;
    }
    if (old) { explicit_bzero(old, old_size); free(old); }
    goto done;
  }
  char name[90], temporary[128];
  filename(name, sid, phase);
  snprintf(temporary, sizeof(temporary), "%s.pending", name);
  int fd = openat(dir, temporary, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
  if (fd < 0) goto done;
  int written = transfer(fd, data, size, 1) == 0 && fsync(fd) == 0;
  close(fd);
  /* Pending state is intentionally retained on failure for operator recovery. */
  if (written && renameat(dir, temporary, dir, name) == 0 && fsync(dir) == 0) result = 0;
done:
  explicit_bzero(data, size); free(data); return result;
}
