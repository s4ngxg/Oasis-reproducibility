#define _GNU_SOURCE

#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "phase_journal.h"

static int fail_directory_sync;
static unsigned directory_sync_failures;

int __real_fsync(int fd);

int __wrap_fsync(int fd) {
  struct stat metadata;
  if (fail_directory_sync && fstat(fd, &metadata) == 0 &&
      S_ISDIR(metadata.st_mode)) {
    directory_sync_failures++;
    errno = EIO;
    return -1;
  }
  return __real_fsync(fd);
}

static void remove_directory(const char *path) {
  DIR *stream = opendir(path);
  struct dirent *entry;
  if (stream == NULL) return;
  while ((entry = readdir(stream)) != NULL) {
    char child[512];
    if (!strcmp(entry->d_name, ".") || !strcmp(entry->d_name, "..")) continue;
    if (snprintf(child, sizeof(child), "%s/%s", path, entry->d_name) > 0)
      unlink(child);
  }
  closedir(stream);
  rmdir(path);
}

int main(void) {
  char directory[] = "/tmp/oasis-phase-journal-test-XXXXXX";
  uint8_t sid[32];
  const uint8_t request[] = "request";
  const uint8_t state[] = "nonce-and-response";
  uint8_t *loaded = NULL;
  size_t loaded_size = 0;
  int fd = -1;
  int status = 1;

  memset(sid, 0x31, sizeof(sid));
  if (mkdtemp(directory) == NULL) return 1;
  fd = phase_journal_open(directory);
  if (fd < 0) goto cleanup;

  /* Rename succeeds, but the first directory sync does not.  The record must
   * remain retryable, and an exact retry must perform a successful sync before
   * returning success. */
  fail_directory_sync = 1;
  if (phase_journal_store(fd, sid, 7, 100, request, sizeof(request) - 1,
                          state, sizeof(state) - 1) == 0 ||
      directory_sync_failures != 1) goto cleanup;
  for (unsigned attempt = 0; attempt < 3; ++attempt) {
    if (phase_journal_store(fd, sid, 7, 100, request, sizeof(request) - 1,
                            state, sizeof(state) - 1) == 0 ||
        phase_journal_load(fd, sid, 7, 99, request, sizeof(request) - 1,
                           &loaded, &loaded_size) != -1 ||
        loaded != NULL || loaded_size != 0 ||
        directory_sync_failures != 1 + 2 * (attempt + 1)) goto cleanup;
  }
  fail_directory_sync = 0;
  if (phase_journal_store(fd, sid, 7, 100, request, sizeof(request) - 1,
                          state, sizeof(state) - 1) != 0 ||
      phase_journal_load(fd, sid, 7, 99, request, sizeof(request) - 1,
                         &loaded, &loaded_size) != 1 ||
      loaded_size != sizeof(state) - 1 ||
      memcmp(loaded, state, loaded_size) != 0) goto cleanup;

  puts("PHASE_JOURNAL_TEST directory_sync_retry=pass exact_replay=pass");
  status = 0;

cleanup:
  if (loaded != NULL) {
    explicit_bzero(loaded, loaded_size);
    free(loaded);
  }
  phase_journal_close(fd);
  remove_directory(directory);
  return status;
}
