#ifndef OASIS_SLAS_SRITL_H
#define OASIS_SLAS_SRITL_H

#include "preswap_protocol.h"

#define SLAS_SCALAR_BYTES 32u
#define SLAS_LOCK_BYTES (BENCH_POINT_BYTES + SLAS_SCALAR_BYTES)

void slas_challenge(bn_t challenge, ec_t scratch, const ec_t nonce,
                    const ec_t statement, const ec_t key, const uint8_t *digest,
                    const bn_t order);
void slas_partial_sign(uint8_t *partial, const ec_t first_nonce,
                       const ec_t combined_nonce, const ec_t statement,
                       const ec_t key, const uint8_t *digest, const bn_t nonce,
                       const bn_t secret, const bn_t order,
                       bn_t scratch_scalar, ec_t scratch_point);
void slas_recover(uint8_t *lock, const uint8_t *partial, const ec_t first_nonce,
                  const ec_t combined_nonce, const ec_t statement, const ec_t key,
                  const uint8_t *digest, const bn_t nonce, const bn_t secret,
                  const bn_t order, bn_t scratch_scalar, bn_t partial_scalar,
                  ec_t scratch_point);
int slas_verify_locked(const bn_t scalar, const ec_t nonce, const ec_t statement,
                       const ec_t key, const uint8_t *digest, const bn_t order,
                       bn_t scratch_scalar, ec_t scratch_point);
void slas_adapt(uint8_t *signature, const uint8_t *lock, const ec_t adapted_nonce,
                const bn_t witness, const bn_t order, bn_t scratch);
int slas_verify_signature(const uint8_t *signature, const ec_t nonce, const ec_t statement,
                          const ec_t adapted_nonce, const ec_t key, const uint8_t *digest,
                          const bn_t order, bn_t scalar, bn_t challenge, ec_t scratch);
int slas_extract(bn_t witness, const uint8_t *signature, const uint8_t *lock,
                 const ec_t statement, const bn_t order, bn_t scratch_scalar, ec_t scratch_point);

#endif
