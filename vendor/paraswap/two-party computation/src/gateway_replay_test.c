/* Exercise the gateway dispatch/replacement path with real ZeroMQ routing. */
#define main gateway_program_main
#include "preswap_gateway.c"
#undef main

int main(void) {
  void *context = zmq_ctx_new(), *backend = NULL, *replacement = NULL;
  gateway_route_t route = {0};
  gateway_worker_t worker = {0};
  gateway_options_t options = {0};
  gateway_metrics_t metrics = {0};
  int status = 1, mandatory = 1, timeout = 1000, linger = 0;
  uint8_t requests[3][BENCH_HEADER_SIZE];
  uint8_t sid[BENCH_DIGEST_BYTES] = {1};
  const uint8_t identity[] = "worker:0";
  if (!context) return 1;
  backend = zmq_socket(context, ZMQ_ROUTER);
  replacement = zmq_socket(context, ZMQ_DEALER);
  if (!backend || !replacement ||
      zmq_setsockopt(backend, ZMQ_ROUTER_MANDATORY, &mandatory, sizeof(mandatory)) ||
      zmq_setsockopt(backend, ZMQ_RCVTIMEO, &timeout, sizeof(timeout)) ||
      zmq_setsockopt(replacement, ZMQ_RCVTIMEO, &timeout, sizeof(timeout)) ||
      zmq_setsockopt(replacement, ZMQ_LINGER, &linger, sizeof(linger)) ||
      zmq_setsockopt(replacement, ZMQ_ROUTING_ID, identity, sizeof(identity)-1) ||
      zmq_bind(backend, "inproc://gateway-replay-test")) goto cleanup;
  route.execution_id = 77;
  route.context_arc_index = 1;
  route.client_seen = 1;
  worker.busy = worker.registered = 1;
  worker.identity_length = sizeof(identity)-1;
  memcpy(worker.identity, identity, worker.identity_length);
  options.count = 5;
  options.context_participants = 3;
  options.mode = BENCH_MODE_ORIGINAL_ITEMWISE;
  options.worker_count = 1;
  for (unsigned i = 0; i < 3; ++i) {
    bench_write_header_sid(requests[i], BENCH_MSG_BATCH_INIT, 1, 0, i, 77, sid);
  }
  uint8_t *initial = malloc(BENCH_HEADER_SIZE);
  if (!initial) goto cleanup;
  memcpy(initial, requests[0], BENCH_HEADER_SIZE);
  if (queue_pending_frame(&route, initial, BENCH_HEADER_SIZE) != RLC_OK) {
    free(initial); goto cleanup;
  }
  if (assign_route(backend, &options, &route, &worker, 0, 0, &metrics) != RLC_OK ||
      route.assigned || !worker.busy || route.pending_head) goto cleanup;
  for (unsigned i = 1; i < 3; ++i) {
    if (dispatch_client_frame(backend, &route, &worker, requests[i],
                              sizeof(requests[i]), &metrics) != RLC_OK ||
        route.assigned || !worker.busy || find_idle_worker(&worker, 1) != -1)
      goto cleanup;
  }
  /* The replacement registration establishes the ROUTER identity before
   * assign_route sends the ordered recovery sequence. */
  if (zmq_connect(replacement, "inproc://gateway-replay-test") ||
      zmq_send(replacement, requests[0], sizeof(requests[0]), 0) < 0)
    goto cleanup;
  uint8_t received_identity[MAX_ROUTING_ID_BYTES], *payload = NULL;
  size_t identity_length = 0, payload_length = 0;
  if (recv_routed(backend, received_identity, &identity_length,
                  &payload, &payload_length) != RLC_OK) goto cleanup;
  free(payload);
  if (assign_route(backend, &options, &route, &worker, 0, 0, &metrics) != RLC_OK)
    goto cleanup;
  uint8_t buffer[ASSIGNMENT_BYTES];
  if (zmq_recv(replacement, buffer, sizeof(buffer), 0) != ASSIGNMENT_BYTES)
    goto cleanup;
  for (unsigned i = 0; i < 3; ++i) {
    if (zmq_recv(replacement, buffer, sizeof(buffer), 0) != BENCH_HEADER_SIZE ||
        memcmp(buffer, requests[i], BENCH_HEADER_SIZE)) goto cleanup;
  }
  if (!route.assigned || !worker.busy || metrics.backend_sent != 3 ||
      route.pending_head || route.pending_count || metrics.assignments != 2)
    goto cleanup;
  puts("gateway worker recovery: reserved slot and ordered in-flight replay PASS");
  status = 0;
cleanup:
  free_pending_frames(&route);
  free_replay_frames(&route);
  if (replacement) zmq_close(replacement);
  if (backend) zmq_close(backend);
  zmq_ctx_term(context);
  return status;
}
