import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { hashToCurve, secp256k1 } from '@noble/curves/secp256k1';

const message = '';
const dst = 'OASIS-PEDERSEN-H-v3-with-secp256k1_XMD:SHA-256_SSWU_RO_';
const h = hashToCurve(new TextEncoder().encode(message), { DST: dst });
assert(!h.equals(secp256k1.ProjectivePoint.ZERO));
assert(!h.equals(secp256k1.ProjectivePoint.BASE));
assert.equal(h.toHex(true), '026031b16f3c7e6ce3fea0cb21025766198387e03f950bdeafb4a9284f45f24416');
assert.equal(h.add(secp256k1.ProjectivePoint.BASE).toHex(true),
  '02f4c20f3bfe919b0a00e9591b785d0024b3b1f7c51318ba67ffaab606623873fe');
for (const [file, marker] of [
  ['../../vendor/oasis-linear/src/core.cpp', 'constexpr Point kPedersenH = {'],
  ['../../vendor/paraswap/two-party computation/src/preswap_joint.c',
   'static const uint8_t encoded[BENCH_POINT_BYTES] = {'],
]) {
  const source = readFileSync(new URL(file, import.meta.url), 'utf8');
  const initializer = source.split(marker)[1].split('};')[0];
  const encoded = [...initializer.matchAll(/0x([0-9a-f]{2})/g)].map(m => m[1]).join('');
  assert.equal(encoded, h.toHex(true), `generator drift: ${file}`);
}
console.log(JSON.stringify({
  suite: 'secp256k1_XMD:SHA-256_SSWU_RO_',
  standard: 'RFC 9380 sections 8.7 and J.8.1',
  implementation: '@noble/curves@1.9.7',
  message_utf8: message,
  dst_utf8: dst,
  h_compressed: h.toHex(true),
  h_sec1_uncompressed: h.toHex(false),
  g_plus_h_compressed: h.add(secp256k1.ProjectivePoint.BASE).toHex(true),
}, null, 2));
