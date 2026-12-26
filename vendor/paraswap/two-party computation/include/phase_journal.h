#ifndef OASIS_PHASE_JOURNAL_H
#define OASIS_PHASE_JOURNAL_H

#include <stddef.h>
#include <stdint.h>

/* One exclusive owner per directory. Records may contain secret nonce state. */
int phase_journal_open(const char *directory);
void phase_journal_close(int directory_fd);
/* 1: present, 0: absent, -1: invalid/expired/conflicting or I/O error.
 * Caller owns the returned buffer and must clear secret state before freeing. */
int phase_journal_load(int directory_fd, const uint8_t sid[32], uint32_t phase,
                       uint64_t now, const uint8_t *request, size_t request_size,
                       uint8_t **state, size_t *state_size);
/* Immutable publish: an existing record must match expiry, request and state. */
int phase_journal_store(int directory_fd, const uint8_t sid[32], uint32_t phase,
                        uint64_t expiry, const uint8_t *request, size_t request_size,
                        const uint8_t *state, size_t state_size);
#endif
