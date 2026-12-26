#include <string.h>

#include "slas_sritl.h"

/* Wang et al., TIFS 2026, Fig. 7: c = H((R1 + R2 + Y) || X || M).
 * The reconstruction fixes RELIC's compressed points, 32-byte M and SHA-256. */
void slas_challenge(bn_t challenge, ec_t scratch, const ec_t nonce,
                    const ec_t statement, const ec_t key, const uint8_t *digest,
                    const bn_t order) {
  uint8_t input[2 * BENCH_POINT_BYTES + BENCH_DIGEST_BYTES];
  uint8_t hash[BENCH_DIGEST_BYTES];
  ec_add(scratch, nonce, statement);
  ec_norm(scratch, scratch);
  ec_write_bin(input, BENCH_POINT_BYTES, scratch, 1);
  ec_write_bin(input + BENCH_POINT_BYTES, BENCH_POINT_BYTES, key, 1);
  memcpy(input + 2 * BENCH_POINT_BYTES, digest, BENCH_DIGEST_BYTES);
  md_map(hash, input, sizeof(input));
  bn_read_bin(challenge, hash, sizeof(hash));
  bn_mod(challenge, challenge, order);
}

void slas_partial_sign(uint8_t *partial, const ec_t first_nonce,
                       const ec_t combined_nonce, const ec_t statement,
                       const ec_t key, const uint8_t *digest, const bn_t nonce,
                       const bn_t secret, const bn_t order,
                       bn_t scratch_scalar, ec_t scratch_point) {
  slas_challenge(scratch_scalar, scratch_point, combined_nonce, statement, key, digest, order);
  bn_mul(scratch_scalar, scratch_scalar, secret);
  bn_add(scratch_scalar, scratch_scalar, nonce);
  bn_mod(scratch_scalar, scratch_scalar, order);
  ec_write_bin(partial, BENCH_POINT_BYTES, first_nonce, 1);
  bn_write_bin(partial + BENCH_POINT_BYTES, SLAS_SCALAR_BYTES, scratch_scalar);
}

void slas_recover(uint8_t *lock, const uint8_t *partial, const ec_t first_nonce,
                  const ec_t combined_nonce, const ec_t statement, const ec_t key,
                  const uint8_t *digest, const bn_t nonce, const bn_t secret,
                  const bn_t order, bn_t scratch_scalar, bn_t partial_scalar,
                  ec_t scratch_point) {
  uint8_t canonical[BENCH_POINT_BYTES];
  ec_write_bin(canonical, sizeof(canonical), first_nonce, 1);
  bn_read_bin(partial_scalar, partial + BENCH_POINT_BYTES, SLAS_SCALAR_BYTES);
  if (memcmp(canonical, partial, sizeof(canonical)) != 0 ||
      bn_cmp(partial_scalar, order) != RLC_LT) RLC_THROW(ERR_NO_VALID);
  slas_challenge(scratch_scalar, scratch_point, combined_nonce, statement, key, digest, order);
  bn_mul(scratch_scalar, scratch_scalar, secret);
  bn_add(scratch_scalar, scratch_scalar, nonce);
  bn_add(scratch_scalar, scratch_scalar, partial_scalar);
  bn_mod(scratch_scalar, scratch_scalar, order);
  ec_write_bin(lock, BENCH_POINT_BYTES, combined_nonce, 1);
  bn_write_bin(lock + BENCH_POINT_BYTES, SLAS_SCALAR_BYTES, scratch_scalar);
}

int slas_verify_locked(const bn_t scalar, const ec_t nonce, const ec_t statement,
                       const ec_t key, const uint8_t *digest, const bn_t order,
                       bn_t scratch_scalar, ec_t scratch_point) {
  if (bn_cmp(scalar, order) != RLC_LT) return 0;
  slas_challenge(scratch_scalar, scratch_point, nonce, statement, key, digest, order);
  bn_sub(scratch_scalar, order, scratch_scalar);
  bn_mod(scratch_scalar, scratch_scalar, order);
  ec_mul_sim_gen(scratch_point, scalar, key, scratch_scalar);
  ec_norm(scratch_point, scratch_point);
  return ec_cmp(scratch_point, nonce) == RLC_EQ;
}

/* Figure 10 / Section III-D: the final signature publishes (R + Y, s_tilde + y). */
void slas_adapt(uint8_t *signature, const uint8_t *lock, const ec_t adapted_nonce,
                const bn_t witness, const bn_t order, bn_t scratch) {
  bn_read_bin(scratch, lock + BENCH_POINT_BYTES, SLAS_SCALAR_BYTES);
  bn_add(scratch, scratch, witness);
  bn_mod(scratch, scratch, order);
  ec_write_bin(signature, BENCH_POINT_BYTES, adapted_nonce, 1);
  bn_write_bin(signature + BENCH_POINT_BYTES, SLAS_SCALAR_BYTES, scratch);
}

int slas_verify_signature(const uint8_t *signature, const ec_t nonce, const ec_t statement,
                          const ec_t adapted_nonce, const ec_t key, const uint8_t *digest,
                          const bn_t order, bn_t scalar, bn_t challenge, ec_t scratch) {
  uint8_t expected[BENCH_POINT_BYTES];
  ec_write_bin(expected, sizeof(expected), adapted_nonce, 1);
  bn_read_bin(scalar, signature + BENCH_POINT_BYTES, SLAS_SCALAR_BYTES);
  if (memcmp(signature, expected, sizeof(expected)) != 0 || bn_cmp(scalar, order) != RLC_LT)
    return 0;
  slas_challenge(challenge, scratch, nonce, statement, key, digest, order);
  bn_sub(challenge, order, challenge);
  bn_mod(challenge, challenge, order);
  ec_mul_sim_gen(scratch, scalar, key, challenge);
  ec_norm(scratch, scratch);
  return ec_cmp(scratch, adapted_nonce) == RLC_EQ;
}

/* Called only after both the locked and adapted signatures have been verified. */
int slas_extract(bn_t witness, const uint8_t *signature, const uint8_t *lock,
                 const ec_t statement, const bn_t order, bn_t scratch_scalar, ec_t scratch_point) {
  bn_read_bin(witness, signature + BENCH_POINT_BYTES, SLAS_SCALAR_BYTES);
  bn_read_bin(scratch_scalar, lock + BENCH_POINT_BYTES, SLAS_SCALAR_BYTES);
  bn_sub(witness, witness, scratch_scalar);
  bn_mod(witness, witness, order);
  if (bn_is_zero(witness)) return 0;
  ec_mul_gen(scratch_point, witness);
  ec_norm(scratch_point, scratch_point);
  return ec_cmp(scratch_point, statement) == RLC_EQ;
}
