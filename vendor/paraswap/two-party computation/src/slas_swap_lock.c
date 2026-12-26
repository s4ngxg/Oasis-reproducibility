#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "host_handoff.h"
#include "slas_sritl.h"
#include "transport_auth.h"
#include "zmq.h"

#define MAX_ITEMS 127u
#define REQUEST_ITEM_BYTES (BENCH_DIGEST_BYTES + SLAS_LOCK_BYTES)

enum stage {
  CLIENT_SETUP = 200, SERVER_SETUP, CLIENT_VECTOR, SERVER_VECTOR, CLIENT_SWAP, SERVER_SWAP
};

typedef struct {
  ec_t joint[MAX_ITEMS];
  bn_t signing[MAX_ITEMS];
  ec_t local_nonce, peer_nonce, combined, statement, adapted_nonce, scratch;
  bn_t nonce, order, scalar, partial, witness;
  uint8_t messages[MAX_ITEMS][BENCH_DIGEST_BYTES];
  uint8_t locks[MAX_ITEMS][SLAS_LOCK_BYTES];
  uint8_t expected_keys[2][MAX_ITEMS][BENCH_POINT_BYTES];
  int provisioned;
} inputs_t;

static void nonzero(bn_t out, const bn_t order) {
  do { bn_rand_mod(out, order); } while (bn_is_zero(out));
}

static int load_messages(inputs_t *state, const bench_options_t *opts) {
  FILE *input = fopen(opts->host_message_digests, "rb");
  if (input == NULL) return RLC_ERR;
  size_t blocks = fread(state->messages, BENCH_DIGEST_BYTES, opts->count, input);
  int exact = blocks == opts->count && fgetc(input) == EOF && !ferror(input);
  fclose(input);
  return exact ? RLC_OK : RLC_ERR;
}

static void make_inputs(inputs_t *state, const bench_options_t *opts, int with_swap) {
  unsigned count = opts->count;
  ec_new(state->local_nonce); ec_new(state->peer_nonce); ec_new(state->combined);
  ec_new(state->statement); ec_new(state->scratch);
  bn_new(state->nonce); bn_new(state->order); bn_new(state->scalar); bn_new(state->partial);
  if (with_swap) {
    ec_new(state->adapted_nonce);
    bn_new(state->witness);
  }
  ec_curve_get_ord(state->order);
  nonzero(state->nonce, state->order);
  ec_mul_gen(state->local_nonce, state->nonce);
  state->provisioned = opts->host_address_keys_fd >= 0;
  if (state->provisioned) {
    FILE *file = fopen(opts->host_statements, "rb");
    if (!file) RLC_THROW(ERR_NO_VALID);
    int exact = fread(state->expected_keys[0], BENCH_POINT_BYTES, count, file) == count &&
                fread(state->expected_keys[1], BENCH_POINT_BYTES, count, file) == count &&
                fgetc(file) == EOF && !ferror(file);
    fclose(file);
    if (!exact) RLC_THROW(ERR_NO_VALID);
  }
  for (unsigned i = 0; i < count; i++) {
    ec_new(state->joint[i]); bn_new(state->signing[i]);
    if (state->provisioned) {
      if (host_read_address_key(opts->host_address_keys_fd, count, i,
                                state->signing[i], state->joint[i]) != RLC_OK)
        RLC_THROW(ERR_NO_VALID);
    } else {
      nonzero(state->signing[i], state->order);
      ec_mul_gen(state->joint[i], state->signing[i]);
    }
  }
}

static void free_inputs(inputs_t *state, unsigned count) {
  for (unsigned i = 0; i < count; i++) {
    if (state->signing[i] != NULL) bn_zero(state->signing[i]);
    bn_free(state->signing[i]); ec_free(state->joint[i]);
  }
  if (state->nonce != NULL) bn_zero(state->nonce);
  if (state->scalar != NULL) bn_zero(state->scalar);
  if (state->witness != NULL) bn_zero(state->witness);
  bn_free(state->nonce); bn_free(state->order); bn_free(state->scalar); bn_free(state->partial);
  bn_free(state->witness);
  ec_free(state->local_nonce); ec_free(state->peer_nonce); ec_free(state->combined);
  ec_free(state->statement); ec_free(state->scratch);
  ec_free(state->adapted_nonce);
}

static void write_header(uint8_t *frame, unsigned type, const bench_options_t *opts) {
  bench_write_header_sid(frame, (bench_msg_type_t)type, opts->count, opts->pair_id,
                         0, opts->execution_id, opts->context_seed);
}

static int receive(void *socket, unsigned type, const bench_options_t *opts,
                   uint8_t *frame, size_t expected) {
  bench_header_t header;
  size_t length = 0;
  uint8_t *wire = NULL;
  if (bench_recv_frame(socket, &wire, &length) != RLC_OK) return RLC_ERR;
  int valid = length == expected && bench_read_header(wire, length, &header) == RLC_OK &&
      header.type == type && header.count == opts->count && header.pair_id == opts->pair_id &&
      header.execution_id == opts->execution_id && header.first_ordinal == 0 &&
      bench_digest_equal(header.sid, opts->context_seed);
  if (valid) memcpy(frame, wire, length);
  free(wire);
  return valid ? RLC_OK : RLC_ERR;
}

static int read_point(ec_t point, const uint8_t *data) {
  uint8_t canonical[BENCH_POINT_BYTES];
  if (data[0] != 2 && data[0] != 3) return RLC_ERR;
  ec_read_bin(point, data, BENCH_POINT_BYTES);
  if (ec_is_infty(point) || !ec_on_curve(point)) return RLC_ERR;
  ec_write_bin(canonical, sizeof(canonical), point, 1);
  return memcmp(canonical, data, sizeof(canonical)) == 0 ? RLC_OK : RLC_ERR;
}

/* Models input provisioning for Fig. 9. This does not run Fig. 8 / VTKR. */
static int setup(void *socket, unsigned client, const bench_options_t *opts,
                 inputs_t *state) {
  uint8_t outgoing[BENCH_HEADER_SIZE + (MAX_ITEMS + 1u) * BENCH_POINT_BYTES];
  uint8_t incoming[sizeof(outgoing)];
  size_t length = BENCH_HEADER_SIZE + (opts->count + 1u) * BENCH_POINT_BYTES;
  write_header(outgoing, client ? CLIENT_SETUP : SERVER_SETUP, opts);
  ec_write_bin(outgoing + BENCH_HEADER_SIZE, BENCH_POINT_BYTES, state->local_nonce, 1);
  for (unsigned i = 0; i < opts->count; i++) {
    uint8_t *key = outgoing + BENCH_HEADER_SIZE + (i + 1u) * BENCH_POINT_BYTES;
    ec_write_bin(key, BENCH_POINT_BYTES, state->joint[i], 1);
    if (state->provisioned && memcmp(key, state->expected_keys[!client][i], BENCH_POINT_BYTES))
      return RLC_ERR;
  }
  if (client && bench_send_frame(socket, outgoing, length) != RLC_OK) return RLC_ERR;
  if (receive(socket, client ? SERVER_SETUP : CLIENT_SETUP, opts, incoming, length) != RLC_OK)
    return RLC_ERR;
  if (read_point(state->peer_nonce, incoming + BENCH_HEADER_SIZE) != RLC_OK)
    return RLC_ERR;
  ec_add(state->combined, state->local_nonce, state->peer_nonce);
  ec_norm(state->combined, state->combined);
  if (ec_is_infty(state->combined)) return RLC_ERR;
  for (unsigned i = 0; i < opts->count; i++) {
    const uint8_t *key = incoming + BENCH_HEADER_SIZE + (i + 1u) * BENCH_POINT_BYTES;
    if ((state->provisioned && memcmp(key, state->expected_keys[client][i], BENCH_POINT_BYTES)) ||
        read_point(state->scratch, key) != RLC_OK) return RLC_ERR;
    ec_add(state->joint[i], state->joint[i], state->scratch);
    ec_norm(state->joint[i], state->joint[i]);
    if (ec_is_infty(state->joint[i])) return RLC_ERR;
  }
  return client ? RLC_OK : bench_send_frame(socket, outgoing, length);
}

static int check_lock(inputs_t *state, unsigned i, const uint8_t *data) {
  uint8_t expected[BENCH_POINT_BYTES];
  ec_write_bin(expected, sizeof(expected), state->combined, 1);
  if (memcmp(expected, data, sizeof(expected)) != 0) return 0;
  bn_read_bin(state->partial, data + BENCH_POINT_BYTES, SLAS_SCALAR_BYTES);
  return slas_verify_locked(state->partial, state->combined, state->statement,
                            state->joint[i], state->messages[i], state->order,
                            state->scalar, state->scratch);
}

static int swap_lock(void *socket, unsigned client, const bench_options_t *opts,
                     inputs_t *state, long long started, int with_swap) {
  uint8_t request[BENCH_HEADER_SIZE + BENCH_POINT_BYTES + MAX_ITEMS * REQUEST_ITEM_BYTES];
  uint8_t response[BENCH_HEADER_SIZE + MAX_ITEMS * SLAS_LOCK_BYTES];
  uint8_t lock[SLAS_LOCK_BYTES];
  const unsigned m = opts->context_participants;
  const unsigned mtilde = opts->count - m;
  const size_t request_len = BENCH_HEADER_SIZE + BENCH_POINT_BYTES + opts->count * REQUEST_ITEM_BYTES;
  const size_t reply_len = BENCH_HEADER_SIZE + mtilde * SLAS_LOCK_BYTES;
  const size_t setup_bytes = BENCH_HEADER_SIZE + (opts->count + 1u) * BENCH_POINT_BYTES;
  uint8_t *cursor = request + BENCH_HEADER_SIZE + BENCH_POINT_BYTES;
  long long swap_start = bench_monotonic_ns();
  if (client) {
    nonzero(state->scalar, state->order);
    if (with_swap) bn_copy(state->witness, state->scalar);
    ec_mul_gen(state->statement, state->scalar);
    write_header(request, CLIENT_VECTOR, opts);
    ec_write_bin(request + BENCH_HEADER_SIZE, BENCH_POINT_BYTES, state->statement, 1);
    for (unsigned i = 0; i < opts->count; i++, cursor += REQUEST_ITEM_BYTES) {
      memcpy(cursor, state->messages[i], BENCH_DIGEST_BYTES);
      slas_partial_sign(cursor + BENCH_DIGEST_BYTES, state->local_nonce,
                        state->combined, state->statement, state->joint[i],
                        state->messages[i], state->nonce, state->signing[i],
                        state->order, state->scalar, state->scratch);
    }
    if (opts->inject_bad_final) request[BENCH_HEADER_SIZE + BENCH_POINT_BYTES +
                                        REQUEST_ITEM_BYTES - 1u] ^= 1;
    if (bench_send_frame(socket, request, request_len) != RLC_OK ||
        receive(socket, SERVER_VECTOR, opts, response, reply_len) != RLC_OK) return RLC_ERR;
    for (unsigned i = m; i < opts->count; i++)
      if (!check_lock(state, i, response + BENCH_HEADER_SIZE + (i - m) * SLAS_LOCK_BYTES))
        return RLC_ERR;
  } else {
    if (receive(socket, CLIENT_VECTOR, opts, request, request_len) != RLC_OK ||
        read_point(state->statement, request + BENCH_HEADER_SIZE) != RLC_OK)
      return RLC_ERR;
    write_header(response, SERVER_VECTOR, opts);
    for (unsigned i = 0; i < opts->count; i++, cursor += REQUEST_ITEM_BYTES) {
      if (!bench_digest_equal(cursor, state->messages[i])) return RLC_ERR;
      uint8_t *destination = i < m ? lock : response + BENCH_HEADER_SIZE + (i - m) * SLAS_LOCK_BYTES;
      slas_recover(destination, cursor + BENCH_DIGEST_BYTES, state->peer_nonce,
                   state->combined, state->statement, state->joint[i],
                   state->messages[i], state->nonce, state->signing[i],
                   state->order, state->scalar, state->partial, state->scratch);
      if (i < m && !check_lock(state, i, lock)) return RLC_ERR;
      if (with_swap) memcpy(state->locks[i], destination, SLAS_LOCK_BYTES);
    }
    if (opts->inject_bad_server_partial) response[reply_len - 1u] ^= 1;
    if (bench_send_frame(socket, response, reply_len) != RLC_OK) return RLC_ERR;
  }
  long long end = bench_monotonic_ns();
  if (client && with_swap) memcpy(state->locks[m], response + BENCH_HEADER_SIZE,
                                  mtilde * SLAS_LOCK_BYTES);
  printf("SLAS_SWAP_LOCK\t%s\t%u\t%u\t%lld\t%lld\t%zu\t%zu\t%zu\n",
         client ? "client" : "server", opts->count, client ? mtilde : m,
         end - swap_start, end - started, client ? request_len : reply_len,
         client ? reply_len : request_len, setup_bytes);
  return RLC_OK;
}

/* Figure 10 witness flow, with signed vectors carried by TCP in lieu of ledgers. */
static int swap_signatures(void *socket, unsigned client, const bench_options_t *opts,
                           inputs_t *state) {
  uint8_t outgoing[BENCH_HEADER_SIZE + MAX_ITEMS * SLAS_LOCK_BYTES];
  uint8_t incoming[sizeof(outgoing)];
  const unsigned m = opts->context_participants, mtilde = opts->count - m;
  const unsigned send_start = client ? m : 0, send_count = client ? mtilde : m;
  const unsigned recv_start = client ? 0 : m, recv_count = client ? m : mtilde;
  const size_t sent = BENCH_HEADER_SIZE + send_count * SLAS_LOCK_BYTES;
  const size_t received = BENCH_HEADER_SIZE + recv_count * SLAS_LOCK_BYTES;
  const long long started = bench_monotonic_ns();
  ec_add(state->adapted_nonce, state->combined, state->statement);
  ec_norm(state->adapted_nonce, state->adapted_nonce);
  if (ec_is_infty(state->adapted_nonce)) return RLC_ERR;
  write_header(outgoing, client ? CLIENT_SWAP : SERVER_SWAP, opts);

  if (client) {
    for (unsigned i = 0; i < send_count; i++)
      slas_adapt(outgoing + BENCH_HEADER_SIZE + i * SLAS_LOCK_BYTES, state->locks[send_start + i],
                 state->adapted_nonce, state->witness, state->order, state->scalar);
    if (opts->inject_bad_open) outgoing[sent - 1] ^= 1;
    if (bench_send_frame(socket, outgoing, sent) != RLC_OK) return RLC_ERR;
  }
  if (receive(socket, client ? SERVER_SWAP : CLIENT_SWAP, opts, incoming, received) != RLC_OK)
    return RLC_ERR;
  for (unsigned i = 0; i < recv_count; i++) {
    unsigned idx = recv_start + i;
    if (!slas_verify_signature(incoming + BENCH_HEADER_SIZE + i * SLAS_LOCK_BYTES,
                              state->combined, state->statement, state->adapted_nonce,
                              state->joint[idx], state->messages[idx], state->order,
                              state->scalar, state->partial, state->scratch))
      return RLC_ERR;
  }
  if (!client) {
    /* Y is public; P2 learns y only from the verified P1 signature. */
    if (!slas_extract(state->witness, incoming + BENCH_HEADER_SIZE, state->locks[recv_start],
                      state->statement, state->order, state->scalar, state->scratch))
      return RLC_ERR;
    for (unsigned i = 0; i < send_count; i++)
      slas_adapt(outgoing + BENCH_HEADER_SIZE + i * SLAS_LOCK_BYTES, state->locks[send_start + i],
                 state->adapted_nonce, state->witness, state->order, state->scalar);
    if (opts->inject_bad_open) outgoing[sent - 1] ^= 1;
    if (bench_send_frame(socket, outgoing, sent) != RLC_OK) return RLC_ERR;
  }
  const long long elapsed = bench_monotonic_ns() - started;
  if (opts->host_output_fd >= 0) {
    // The local ledger fixture consumes only the peer vector already verified above.
    struct stat file;
    size_t length = received - BENCH_HEADER_SIZE;
    if (fstat(opts->host_output_fd, &file) || !S_ISREG(file.st_mode) || file.st_size != 0 ||
        pwrite(opts->host_output_fd, incoming + BENCH_HEADER_SIZE, length, 0) != (ssize_t)length)
      return RLC_ERR;
  }
  printf("SLAS_SWAP\t%s\t%u\t%u\t%u\t%u\t%lld\t%zu\t%zu\n",
         client ? "client" : "server", opts->count, send_count, recv_count, !client,
         elapsed, sent, received);
  return RLC_OK;
}

int main(int argc, char **argv) {
  bench_options_t opts;
  const int with_swap = argc > 1 && (!strcmp(argv[1], "client-swap") || !strcmp(argv[1], "server-swap"));
  if (argc < 2 || (!with_swap && strcmp(argv[1], "client") && strcmp(argv[1], "server")) ||
      bench_parse_options(argc - 1, argv + 1, &opts) != RLC_OK ||
      opts.count < 3 || opts.count > MAX_ITEMS || !opts.use_tcp ||
      opts.use_gateway || !opts.host_message_digests[0] ||
      ((opts.host_address_keys_fd >= 0) != (opts.host_statements[0] != '\0')) ||
      (opts.host_output_fd >= 0 && (!with_swap || opts.host_address_keys_fd < 0))) {
    fprintf(stderr, "usage: %s client|server|client-swap|server-swap <authenticated TCP options and digests>\n",
            argv[0]);
    return 2;
  }
  const unsigned client = !strcmp(argv[1], "client") || !strcmp(argv[1], "client-swap");
  void *context = zmq_ctx_new();
  void *socket = context ? zmq_socket(context, ZMQ_DEALER) : NULL;
  bench_zap_service_t zap = {0};
  char endpoint[256];
  const int linger = 1000, timeout = (int)opts.io_timeout_ms;
  const int64_t size_limit = BENCH_HEADER_SIZE + BENCH_POINT_BYTES + MAX_ITEMS * REQUEST_ITEM_BYTES + 256;
  inputs_t *state = calloc(1, sizeof(*state));
  int success = 0;
  if (!socket || !state ||
      zmq_setsockopt(socket, ZMQ_LINGER, &linger, sizeof(linger)) ||
      zmq_setsockopt(socket, ZMQ_MAXMSGSIZE, &size_limit, sizeof(size_limit)) ||
      zmq_setsockopt(socket, ZMQ_RCVTIMEO, &timeout, sizeof(timeout)) ||
      zmq_setsockopt(socket, ZMQ_SNDTIMEO, &timeout, sizeof(timeout)) ||
      load_messages(state, &opts) != RLC_OK || init() != RLC_OK) goto cleanup;
  if (client ?
      (bench_curve_configure_client(socket, &opts) != RLC_OK ||
       bench_make_client_endpoint(endpoint, sizeof(endpoint), &opts) != RLC_OK ||
       zmq_connect(socket, endpoint) != 0) :
      (bench_zap_start(&zap, context, &opts) != RLC_OK ||
       bench_curve_configure_server(socket, &opts) != RLC_OK ||
       bench_make_server_endpoint(endpoint, sizeof(endpoint), &opts) != RLC_OK ||
       zmq_bind(socket, endpoint) != 0)) goto release_crypto;
  RLC_TRY {
    long long started = bench_monotonic_ns();
    make_inputs(state, &opts, with_swap);
    success = setup(socket, client, &opts, state) == RLC_OK &&
              swap_lock(socket, client, &opts, state, started, with_swap) == RLC_OK &&
              (!with_swap || swap_signatures(socket, client, &opts, state) == RLC_OK);
  } RLC_CATCH_ANY {
    success = 0;
  } RLC_FINALLY {
    free_inputs(state, opts.count);
  }
  if (!success && !client) {
    uint8_t abort[BENCH_HEADER_SIZE];
    write_header(abort, BENCH_MSG_ABORT, &opts);
    (void)bench_send_frame(socket, abort, sizeof(abort));
  }
release_crypto:
  clean();
cleanup:
  if (socket) zmq_close(socket);
  if (zap.initialized) bench_zap_stop(&zap);
  if (context) zmq_ctx_destroy(context);
  free(state);
  if (!success) fprintf(stderr, "SLAS Swap Lock rejected or incomplete\n");
  return success ? 0 : 1;
}
