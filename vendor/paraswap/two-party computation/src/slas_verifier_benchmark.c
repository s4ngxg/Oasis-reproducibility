#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "slas_sritl.h"

#define MAX_ITEMS 127u

enum verifier { SLAS_ITEMWISE, OASIS_ITEMWISE, OASIS_AGGREGATE, VERIFIER_COUNT };
static const char *const verifier_names[] = {
    "slas-sritl-itemwise", "oasis-full-itemwise", "oasis-full-aggregate"
};

typedef struct {
  bench_transcript_t transcript;
  ec_t slas_statement;
  ec_t slas_keys[MAX_ITEMS];
  ec_t slas_nonces[MAX_ITEMS];
  bn_t slas_scalars[MAX_ITEMS];
  ec_t client_nonces[MAX_ITEMS];
  ec_t server_nonces[MAX_ITEMS];
  bn_t challenges[MAX_ITEMS];
  bn_t client_partials[MAX_ITEMS];
  bn_t server_partials[MAX_ITEMS];
  bn_t full_scalars[MAX_ITEMS];
} corpus_t;

static const uint8_t *message(const corpus_t *corpus, unsigned item) {
  return corpus->transcript.message_digests + (size_t) item * BENCH_DIGEST_BYTES;
}

static void random_nonzero(bn_t value, const bn_t order) {
  do {
    bn_rand_mod(value, order);
  } while (bn_is_zero(value));
}

static int slas_preverify(const corpus_t *corpus, const bn_t order,
                          bn_t challenge, ec_t scratch) {
  for (unsigned i = 0; i < corpus->transcript.count; i++) {
    if (!slas_verify_locked(corpus->slas_scalars[i], corpus->slas_nonces[i],
          corpus->slas_statement, corpus->slas_keys[i], message(corpus, i),
          order, challenge, scratch)) return 0;
  }
  return 1;
}

static int oasis_preverify(corpus_t *corpus, int aggregate) {
  const bench_transcript_t *tr = &corpus->transcript;
  for (unsigned i = 0; i < tr->count; i++) {
    if (bench_joint_challenge(corpus->challenges[i], message(corpus, i),
                              corpus->client_nonces[i], corpus->server_nonces[i],
                              tr->statements[i]) != RLC_OK) return 0;
    if (!aggregate && !bench_joint_full_verify(
            corpus->full_scalars[i], corpus->client_nonces[i],
            corpus->server_nonces[i], tr->statements[i], tr->joint_public_keys[i],
            corpus->challenges[i], NULL)) return 0;
  }
  if (!aggregate) return 1;
  uint8_t fresh[BENCH_SALT_BYTES], salt[BENCH_SALT_BYTES];
  if (bench_random_salt(fresh) != RLC_OK ||
      bench_derive_verifier_salt(salt, "FULL-PRESIGNATURE", tr->parent_sid,
                                 tr->batch_digest, fresh) != RLC_OK) return 0;
  return bench_joint_batch_verify(
      BENCH_EQUATION_FULL_PRESIGNATURE, tr, BENCH_MODE_BJP_MSM, 0, tr->count,
      (const ec_t *) corpus->client_nonces, (const ec_t *) corpus->server_nonces,
      (const bn_t *) corpus->challenges, (const bn_t *) corpus->server_partials,
      (const bn_t *) corpus->client_partials, (const bn_t *) corpus->full_scalars,
      salt, NULL);
}

static int benchmark(unsigned count, unsigned trials, unsigned warmup) {
  corpus_t *corpus = calloc(1, sizeof(*corpus));
  if (corpus == NULL) return 1;
  bench_options_t opts = {
    .mode = BENCH_MODE_BJP_MSM, .count = count, .pair_id = 3, .execution_id = 19,
    .context_participants = (count + 1) / 2, .context_epoch = 9,
    .context_expiry = 7200, .context_arc_index = 4, .context_seed_set = 1,
    .host_key_fd = -1, .host_output_fd = -1, .host_address_keys_fd = -1,
    .host_client_keys_fd = -1, .host_server_keys_fd = -1,
  };
  memset(opts.context_seed, 0x42, sizeof(opts.context_seed));
  ec_t first_nonce_point, combined_nonce, key_component, base_client_public;
  ec_t base_server_public, scratch;
  bn_t order, nonce_first, nonce_second, base_client, base_server;
  bn_t first_secret, second_secret, scalar, challenge;
  ec_null(first_nonce_point); ec_null(combined_nonce); ec_null(key_component);
  ec_null(base_client_public); ec_null(base_server_public); ec_null(scratch);
  ec_null(corpus->slas_statement);
  bn_null(order); bn_null(nonce_first); bn_null(nonce_second);
  bn_null(base_client); bn_null(base_server); bn_null(first_secret);
  bn_null(second_secret); bn_null(scalar); bn_null(challenge);
  int result = 1;

  RLC_TRY {
    ec_new(first_nonce_point); ec_new(combined_nonce); ec_new(key_component);
    ec_new(base_client_public); ec_new(base_server_public); ec_new(scratch);
    ec_new(corpus->slas_statement);
    bn_new(order); bn_new(nonce_first); bn_new(nonce_second);
    bn_new(base_client); bn_new(base_server); bn_new(first_secret);
    bn_new(second_secret); bn_new(scalar); bn_new(challenge);
    ec_curve_get_ord(order);
    random_nonzero(base_client, order);
    random_nonzero(base_server, order);
    ec_mul_gen(base_client_public, base_client);
    ec_mul_gen(base_server_public, base_server);
    if (bench_transcript_init(&corpus->transcript, &opts, base_client_public,
                              base_server_public) != RLC_OK) RLC_THROW(ERR_NO_VALID);

    random_nonzero(nonce_first, order);
    random_nonzero(nonce_second, order);
    random_nonzero(scalar, order);
    ec_mul_gen(corpus->slas_statement, scalar);
    ec_mul_gen(first_nonce_point, nonce_first);
    ec_mul_gen(combined_nonce, nonce_second);
    ec_add(combined_nonce, first_nonce_point, combined_nonce);
    ec_norm(combined_nonce, combined_nonce);
    for (unsigned i = 0; i < count; i++) {
      uint8_t partial[SLAS_LOCK_BYTES], lock[SLAS_LOCK_BYTES];
      ec_new(corpus->slas_keys[i]); ec_new(corpus->slas_nonces[i]);
      bn_new(corpus->slas_scalars[i]);
      ec_new(corpus->client_nonces[i]); ec_new(corpus->server_nonces[i]);
      bn_new(corpus->challenges[i]); bn_new(corpus->client_partials[i]);
      bn_new(corpus->server_partials[i]); bn_new(corpus->full_scalars[i]);
      random_nonzero(first_secret, order);
      random_nonzero(second_secret, order);
      ec_mul_gen(corpus->slas_keys[i], first_secret);
      ec_mul_gen(key_component, second_secret);
      ec_add(corpus->slas_keys[i], corpus->slas_keys[i], key_component);
      ec_norm(corpus->slas_keys[i], corpus->slas_keys[i]);
      slas_partial_sign(partial, first_nonce_point, combined_nonce,
                        corpus->slas_statement, corpus->slas_keys[i], message(corpus, i),
                        nonce_first, first_secret, order, challenge, scratch);
      slas_recover(lock, partial, first_nonce_point,
                   combined_nonce, corpus->slas_statement, corpus->slas_keys[i],
                   message(corpus, i), nonce_second, second_secret, order,
                   challenge, scalar, scratch);
      ec_read_bin(corpus->slas_nonces[i], lock, BENCH_POINT_BYTES);
      bn_read_bin(corpus->slas_scalars[i], lock + BENCH_POINT_BYTES, SLAS_SCALAR_BYTES);
      if (ec_is_infty(corpus->slas_nonces[i]) || !ec_on_curve(corpus->slas_nonces[i]))
        RLC_THROW(ERR_NO_VALID);
    }
    for (unsigned i = 0; i < count; i++) {
      random_nonzero(nonce_first, order);
      random_nonzero(nonce_second, order);
      ec_mul_gen(corpus->client_nonces[i], nonce_first);
      ec_mul_gen(corpus->server_nonces[i], nonce_second);
      if (bench_derive_item_secret(first_secret, base_client, "CLIENT-SIGNING-KEY-v1",
                                   opts.pair_id, i, count) != RLC_OK ||
          bench_derive_item_secret(second_secret, base_server, "SERVER-SIGNING-KEY-v1",
                                   opts.pair_id, i, count) != RLC_OK ||
          bench_joint_challenge(corpus->challenges[i], message(corpus, i),
                                corpus->client_nonces[i], corpus->server_nonces[i],
                                corpus->transcript.statements[i]) != RLC_OK ||
          bench_joint_partial_sign(corpus->client_partials[i], nonce_first,
                                   first_secret, corpus->challenges[i]) != RLC_OK ||
          bench_joint_partial_sign(corpus->server_partials[i], nonce_second,
                                   second_secret, corpus->challenges[i]) != RLC_OK)
        RLC_THROW(ERR_NO_VALID);
      bn_add(corpus->full_scalars[i], corpus->client_partials[i], corpus->server_partials[i]);
      bn_mod(corpus->full_scalars[i], corpus->full_scalars[i], order);
    }

    /* Exercise an invalid locked signature before collecting timings. */
    unsigned last = count - 1;
    bn_copy(scalar, corpus->full_scalars[last]);
    bn_add_dig(corpus->full_scalars[last], scalar, 1);
    bn_mod(corpus->full_scalars[last], corpus->full_scalars[last], order);
    int oasis_rejected = !oasis_preverify(corpus, 0) && !oasis_preverify(corpus, 1);
    bn_copy(corpus->full_scalars[last], scalar);
    bn_copy(scalar, corpus->slas_scalars[last]);
    bn_add_dig(corpus->slas_scalars[last], scalar, 1);
    bn_mod(corpus->slas_scalars[last], corpus->slas_scalars[last], order);
    int slas_rejected = !slas_preverify(corpus, order, challenge, scratch);
    bn_copy(corpus->slas_scalars[last], scalar);
    if (!oasis_rejected || !slas_rejected) RLC_THROW(ERR_NO_VALID);

    for (unsigned round = 0; round < trials + warmup; round++) {
      for (unsigned position = 0; position < VERIFIER_COUNT; position++) {
        unsigned method = (round + position) % VERIFIER_COUNT;
        long long started = bench_monotonic_ns();
        int valid = method == SLAS_ITEMWISE
            ? slas_preverify(corpus, order, challenge, scratch)
            : oasis_preverify(corpus, method == OASIS_AGGREGATE);
        long long elapsed = bench_monotonic_ns() - started;
        if (!valid || elapsed <= 0) RLC_THROW(ERR_NO_VALID);
        if (round >= warmup) printf("%u\t%u\t%u\t%s\t%lld\n",
                                    count, round - warmup, position,
                                    verifier_names[method], elapsed);
      }
    }
    result = 0;
  } RLC_CATCH_ANY {
    fprintf(stderr, "SLAS/Oasis verifier preparation or correctness gate failed\n");
  } RLC_FINALLY {
    for (unsigned i = 0; i < count; i++) {
      ec_free(corpus->slas_keys[i]); ec_free(corpus->slas_nonces[i]);
      bn_free(corpus->slas_scalars[i]);
      ec_free(corpus->client_nonces[i]); ec_free(corpus->server_nonces[i]);
      bn_free(corpus->challenges[i]); bn_free(corpus->client_partials[i]);
      bn_free(corpus->server_partials[i]); bn_free(corpus->full_scalars[i]);
    }
    bench_transcript_free(&corpus->transcript);
    ec_free(first_nonce_point); ec_free(combined_nonce); ec_free(key_component);
    ec_free(base_client_public); ec_free(base_server_public); ec_free(scratch);
    ec_free(corpus->slas_statement);
    bn_free(order); bn_free(nonce_first); bn_free(nonce_second);
    bn_free(base_client); bn_free(base_server); bn_free(first_secret);
    bn_free(second_secret); bn_free(scalar); bn_free(challenge);
    free(corpus);
  }
  return result;
}

static unsigned number(const char *text, unsigned low, unsigned high) {
  char *end;
  errno = 0;
  unsigned long value = strtoul(text, &end, 10);
  if (errno || !*text || *end || value < low || value > high) return high + 1;
  return (unsigned) value;
}

int main(int argc, char **argv) {
  unsigned count = argc == 4 ? number(argv[1], 3, MAX_ITEMS) : 0;
  unsigned trials = argc == 4 ? number(argv[2], 1, 10000) : 0;
  unsigned warmup = argc == 4 ? number(argv[3], 0, 10000) : 0;
  if (count < 3 || count > MAX_ITEMS || count % 2 == 0 ||
      trials < 1 || trials > 10000 || warmup > 10000) {
    fprintf(stderr, "usage: %s ODD_ITEM_COUNT_3_TO_127 TRIALS WARMUP\n", argv[0]);
    return 2;
  }
  if (init() != RLC_OK) return 1;
  int result = benchmark(count, trials, warmup);
  clean();
  return result;
}
