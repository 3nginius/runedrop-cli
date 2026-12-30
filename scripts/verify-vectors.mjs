// Checks protocol v1 against the test vectors without using the Rust code.
//
// Part 1 implements the protocol again from docs/PROTOCOL.md with Node's own HKDF, Argon2id and
// X25519, and WebCrypto's AES-GCM, the API browsers use for bulk encryption. It has to reproduce
// crates/core/tests/vectors/v1.json (transfers), v1-apart.json (transfers whose files are sealed
// apart), v1-previews.json (previews), v1-account.json (accounts) and v1-api-key.json (API keys)
// byte for byte.
//
// Part 2 loads the WebAssembly build of the Rust core and runs it against the same files, so the
// code that ships to browsers is tested too.
//
//   node scripts/verify-vectors.mjs --no-wasm        part 1 only
//   npm run wasm && node scripts/verify-vectors.mjs   both parts

import { readFileSync } from 'node:fs';
import { argon2Sync, createHash, createPrivateKey, createPublicKey, diffieHellman, hkdfSync, webcrypto } from 'node:crypto';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('..', import.meta.url));
const vectors = JSON.parse(readFileSync(`${root}crates/core/tests/vectors/v1.json`, 'utf8'));
const { subtle } = webcrypto;

const CHUNK = 1 << 20;
const TAG = 16;
const hex = (bytes) => Buffer.from(bytes).toString('hex');
const unhex = (text) => new Uint8Array(Buffer.from(text, 'hex'));
const b64url = (bytes) => Buffer.from(bytes).toString('base64url');
const concat = (...parts) => new Uint8Array(Buffer.concat(parts.map((p) => Buffer.from(p))));
const pattern = (length) => Uint8Array.from({ length }, (_, i) => i % 251);
const sha256 = (...parts) => createHash('sha256').update(concat(...parts)).digest();

let checks = 0;
const failures = [];
function same(what, actual, expected) {
  checks += 1;
  if (actual !== expected) failures.push(`${what}\n    expected ${expected}\n    actual   ${actual}`);
}

// ---------------------------------------------------------------- protocol v1 in JavaScript

const kdf = (ikm, label, id) =>
  new Uint8Array(hkdfSync('sha512', ikm, new Uint8Array(0), concat(Buffer.from(`runedrop/v1/${label}`), [0], id), 32));

const stretch = (password, salt) =>
  new Uint8Array(argon2Sync('argon2id', { message: Buffer.from(password, 'utf8'), nonce: salt, memory: 64 * 1024, passes: 3, parallelism: 1, tagLength: 32 }));

const verifier = (token) => sha256(Buffer.from('runedrop/v1/verifier\0'), token);
const keyCheck = (contentKey) => sha256(Buffer.from('runedrop/v1/object-key\0'), contentKey);

function chunkNonce(index, last) {
  const nonce = new Uint8Array(12);
  new DataView(nonce.buffer).setBigUint64(3, BigInt(index));
  nonce[11] = last ? 1 : 0;
  return nonce;
}

const aesKey = (raw) => subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']);
const aesSeal = async (key, iv, data, additionalData = new Uint8Array(0)) =>
  new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv, additionalData, tagLength: 128 }, key, data));

async function sealStream(key, plaintext) {
  const count = Math.max(1, Math.ceil(plaintext.length / CHUNK));
  const parts = [];
  for (let i = 0; i < count; i += 1) {
    parts.push(await aesSeal(key, chunkNonce(i, i === count - 1), plaintext.subarray(i * CHUNK, (i + 1) * CHUNK)));
  }
  return concat(...parts);
}

async function sealManifest(metaKey, id, nonce, json) {
  const body = Buffer.from(json, 'utf8');
  const padded = new Uint8Array(Math.ceil((4 + body.length) / 256) * 256);
  new DataView(padded.buffer).setUint32(0, body.length);
  padded.set(body, 4);
  const aad = concat(Buffer.from('runedrop/v1/manifest\0'), id);
  return concat(nonce, await aesSeal(await aesKey(metaKey), nonce, padded, aad));
}

function deriveTransfer(id, secret, password) {
  const auth = kdf(secret, 'auth', id);
  if (password === null) {
    return { auth, content: kdf(secret, 'content', id), meta: kdf(secret, 'meta', id), previews: kdf(secret, 'previews', id), salt: null, stretched: null, proof: null };
  }
  const salt = kdf(secret, 'password-salt', id).subarray(0, 16);
  const stretched = stretch(password.normalize('NFKC'), salt);
  const ikm = concat(secret, stretched);
  return {
    auth,
    salt,
    stretched,
    proof: kdf(ikm, 'password-proof', id),
    content: kdf(ikm, 'content+password', id),
    meta: kdf(ikm, 'meta+password', id),
    previews: kdf(ikm, 'previews+password', id),
  };
}

// ---------------------------------------------------------------- part 1: independent implementation

same('protocol version', vectors.protocol, 1);
const derived = vectors.transfers.map((t) => deriveTransfer(unhex(t.id), unhex(t.secret), t.password));

vectors.transfers.forEach((t, n) => {
  const d = derived[n];
  const at = `independent / ${t.name} /`;
  if (t.password !== null) same(`${at} NFKC`, t.password.normalize('NFKC'), t.password_nfkc);
  same(`${at} link id`, b64url(unhex(t.id)), t.link_id);
  same(`${at} link key`, b64url(concat([vectors.protocol], unhex(t.secret))), t.link_key);
  same(`${at} auth token`, hex(d.auth), t.auth_token);
  same(`${at} auth verifier`, hex(verifier(d.auth)), t.auth_verifier);
  same(`${at} password salt`, d.salt && hex(d.salt), t.password_salt);
  same(`${at} Argon2id output`, d.stretched && hex(d.stretched), t.password_stretched);
  same(`${at} password proof`, d.proof && hex(d.proof), t.password_proof);
  same(`${at} password verifier`, d.proof && hex(verifier(d.proof)), t.password_verifier);
  same(`${at} content key`, hex(d.content), t.content_key);
  same(`${at} key check`, hex(keyCheck(d.content)), t.key_check);
  same(`${at} meta key`, hex(d.meta), t.meta_key);
});

for (const c of vectors.chunks) {
  const at = `WebCrypto / transfer ${c.transfer} / chunk ${c.index}${c.last ? ' (last)' : ''}, ${c.plaintext.length / 2} bytes /`;
  const key = await aesKey(derived[c.transfer].content);
  same(`${at} nonce`, hex(chunkNonce(c.index, c.last)), c.nonce);
  same(`${at} sealed`, hex(await aesSeal(key, chunkNonce(c.index, c.last), unhex(c.plaintext))), c.sealed);
}

for (const s of vectors.streams) {
  const sealed = await sealStream(await aesKey(derived[s.transfer].content), pattern(s.length));
  const at = `WebCrypto / transfer ${s.transfer} / stream of ${s.length} bytes /`;
  same(`${at} sealed length`, sealed.length, s.sealed_length);
  same(`${at} sealed SHA-256`, hex(sha256(sealed)), s.sealed_sha256);
}

for (const m of vectors.manifests) {
  const t = vectors.transfers[m.transfer];
  const sealed = await sealManifest(derived[m.transfer].meta, unhex(t.id), unhex(m.nonce), m.json);
  same(`WebCrypto / transfer ${m.transfer} / manifest`, hex(sealed), m.sealed);
}

// Files sealed apart (crates/core/tests/vectors/v1-apart.json): each file's key, where its sealed
// stream lies in the object, the leaves and the list check, the version 2 manifest, and what a
// reader refuses.

const apart = JSON.parse(readFileSync(`${root}crates/core/tests/vectors/v1-apart.json`, 'utf8'));

const SEALED_CHUNK = CHUNK + TAG;
const LEAVES = 1024;
const u32 = (n) => { const out = Buffer.alloc(4); out.writeUInt32BE(n); return out; };
const u64 = (n) => { const out = Buffer.alloc(8); out.writeBigUInt64BE(BigInt(n)); return out; };
const storedSize = (plain) => plain + TAG * Math.max(1, Math.ceil(plain / CHUNK));

const fileKey = (contentKey, id, position) =>
  new Uint8Array(hkdfSync('sha512', contentKey, new Uint8Array(0), concat(Buffer.from('runedrop/v1/file-content\0'), id, u32(position)), 32));
const leafOf = (position, begins, stored, check) => sha256(Buffer.from('runedrop/v1/list-leaf\0'), u32(position), u64(begins), u64(stored), check);
const listCheck = (leaves) => sha256(Buffer.from('runedrop/v1/list\0'), leaves);

// Where each file's stream lies: one after another, each stored as a stream of its own.
function placesOf(sizes) {
  let begins = 0;
  return sizes.map((size) => {
    const place = { begins, stored: storedSize(size) };
    begins += place.stored;
    return place;
  });
}

// All 1024 leaves, back to back. Past the last file: at the end of the object, no bytes.
function leavesOf(contentKey, id, sizes) {
  const places = placesOf(sizes);
  const end = places.at(-1).begins + places.at(-1).stored;
  const leaves = [];
  for (let i = 0; i < LEAVES; i += 1) {
    const place = places[i] ?? { begins: end, stored: 0 };
    leaves.push(leafOf(i, place.begins, place.stored, keyCheck(fileKey(contentKey, id, i))));
  }
  return concat(...leaves);
}

const aesOpen = async (key, iv, data) =>
  new Uint8Array(await subtle.decrypt({ name: 'AES-GCM', iv, additionalData: new Uint8Array(0), tagLength: 128 }, key, data));

// A reader enforces the shape as well as the tags: whole chunks before the last, and a last
// chunk without plaintext only at position 0.
async function openStream(key, sealed) {
  const rest = sealed.length % SEALED_CHUNK;
  const shaped = sealed.length < SEALED_CHUNK ? rest >= TAG : rest === 0 || rest > TAG;
  if (!shaped) throw new Error('no sealed stream has this size');
  const count = Math.ceil(sealed.length / SEALED_CHUNK);
  const parts = [];
  for (let i = 0; i < count; i += 1) {
    parts.push(await aesOpen(key, chunkNonce(i, i === count - 1), sealed.subarray(i * SEALED_CHUNK, (i + 1) * SEALED_CHUNK)));
  }
  return concat(...parts);
}

// The object of a transfer sealed apart, read as its manifest's sizes say. Refuses a stored size
// that is not the sum of the files' stored sizes before it decrypts anything.
async function openApart(contentKey, id, sizes, sealed) {
  const places = placesOf(sizes);
  if (sealed.length !== places.at(-1).begins + places.at(-1).stored) throw new Error('not the sum of the stored sizes');
  const files = [];
  for (const [i, place] of places.entries()) {
    const file = await openStream(await aesKey(fileKey(contentKey, id, i)), sealed.subarray(place.begins, place.begins + place.stored));
    if (file.length !== sizes[i]) throw new Error('a file of another size');
    files.push(file);
  }
  return files;
}

// What a manifest's version asks: 1 or 2, and of version 2 at least two files and no key, neither
// beside the list nor on a file. Returns the version.
function manifestVersion(json) {
  const manifest = JSON.parse(json);
  if (manifest.v !== 1 && manifest.v !== 2) throw new Error('unknown version');
  if (manifest.v === 2 && (manifest.files.length < 2 || 'key' in manifest || manifest.files.some((file) => 'key' in file))) {
    throw new Error('not a list of files sealed apart');
  }
  return manifest.v;
}

async function refuses(run) {
  try {
    await run();
    return false;
  } catch {
    return true;
  }
}

same('independent / sealed apart / protocol version', apart.protocol, 1);
const apartObjects = [];
for (const a of apart.transfers) {
  const at = `independent / sealed apart, ${a.name} /`;
  const d = derived[a.transfer];
  const id = unhex(vectors.transfers[a.transfer].id);
  same(`${at} id`, hex(id), a.id);
  same(`${at} content key`, hex(d.content), a.content_key);
  same(`${at} meta key`, hex(d.meta), a.meta_key);

  const sizes = a.files.map((file) => file.size);
  const places = placesOf(sizes);
  const streams = [];
  for (const [i, file] of a.files.entries()) {
    const key = fileKey(d.content, id, i);
    const check = keyCheck(key);
    same(`${at} file ${i} position`, file.position, i);
    same(`${at} file ${i} key`, hex(key), file.file_key);
    same(`${at} file ${i} key check`, hex(check), file.key_check);
    same(`${at} file ${i} begins`, places[i].begins, file.begins);
    same(`${at} file ${i} stored size`, places[i].stored, file.stored);
    same(`${at} file ${i} leaf`, hex(leafOf(i, places[i].begins, places[i].stored, check)), file.leaf);
    const sealed = await sealStream(await aesKey(key), pattern(file.size));
    same(`${at} file ${i} stream length`, sealed.length, file.stored);
    same(`${at} file ${i} stream SHA-256`, hex(sha256(sealed)), file.sealed_sha256);
    if (file.sealed !== null) same(`${at} file ${i} stream`, hex(sealed), file.sealed);
    streams.push(sealed);
  }
  const object = concat(...streams);
  apartObjects.push(object);
  same(`${at} object length`, object.length, a.sealed_length);
  same(`${at} object SHA-256`, hex(sha256(object)), a.sealed_sha256);
  if (a.sealed !== null) same(`${at} object`, hex(object), a.sealed);
  const opened = await openApart(d.content, id, sizes, object);
  for (const [i, file] of opened.entries()) {
    same(`${at} file ${i} opens`, hex(sha256(file)), hex(sha256(pattern(sizes[i]))));
  }
  // The content key seals nothing here: it does not open the first file's first chunk.
  const first = object.subarray(0, Math.min(places[0].stored, SEALED_CHUNK));
  same(`${at} the content key opens no file`, await refuses(async () => aesOpen(await aesKey(d.content), chunkNonce(0, places[0].stored <= SEALED_CHUNK), first)), true);

  for (const s of a.spare) {
    const key = fileKey(d.content, id, s.position);
    same(`${at} spare ${s.position} key`, hex(key), s.file_key);
    same(`${at} spare ${s.position} key check`, hex(keyCheck(key)), s.key_check);
    same(`${at} spare ${s.position} begins at the end`, s.begins, object.length);
    same(`${at} spare ${s.position} has no bytes`, s.stored, 0);
    same(`${at} spare ${s.position} leaf`, hex(leafOf(s.position, object.length, 0, keyCheck(key))), s.leaf);
  }
  const leaves = leavesOf(d.content, id, sizes);
  same(`${at} leaves, length`, leaves.length, LEAVES * 32);
  same(`${at} leaves, SHA-256`, hex(sha256(leaves)), a.leaves_sha256);
  same(`${at} list check`, hex(listCheck(leaves)), a.list_check);
  for (const entry of [...a.files, ...a.spare]) {
    same(`${at} leaf ${entry.position} in the list`, hex(leaves.subarray(entry.position * 32, entry.position * 32 + 32)), entry.leaf);
  }

  const m = a.manifest;
  same(`${at} manifest`, hex(await sealManifest(d.meta, id, unhex(m.nonce), m.json)), m.sealed);
  same(`${at} manifest version`, manifestVersion(m.json), 2);
  const listed = JSON.parse(m.json).files;
  same(`${at} manifest lists the files`, JSON.stringify(listed.map((file) => [file.name, file.size])), JSON.stringify(a.files.map((file) => [file.name, file.size])));
  for (const [i, file] of listed.entries()) {
    same(`${at} manifest, fingerprint of file ${i}`, file.sha256, b64url(sha256(pattern(sizes[i]))));
  }
}

{
  const r = apart.refused;
  const a = apart.transfers[r.transfer];
  const at = `independent / sealed apart, ${a.name} / refused:`;
  const d = derived[a.transfer];
  const id = unhex(a.id);
  const sizes = a.files.map((file) => file.size);
  for (const m of r.manifests) {
    same(`${at} manifest, ${m.what}`, await refuses(() => manifestVersion(m.json)), true);
  }
  for (const o of r.objects) {
    same(`${at} object, ${o.what}`, await refuses(() => openApart(d.content, id, sizes, unhex(o.sealed))), true);
  }
  for (const size of r.stored_sizes) {
    same(`${at} stored size ${size}`, size === a.sealed_length, false);
  }
  // The same object opens once it is whole and in order, so it is the changes that are refused.
  same(`${at} the object itself opens`, await refuses(() => openApart(d.content, id, sizes, unhex(a.sealed))), false);
  // The same bytes read as one stream under the content key, as a version 1 manifest would say.
  same(`${at} the object read as one stream`, await refuses(async () => openStream(await aesKey(d.content), unhex(a.sealed))), true);

  const bounds = apart.stored_size;
  const most = storedSize(100 * 2 ** 30) + TAG * 999;
  const allowed = (size) => size >= 2 * TAG && size <= most;
  same('independent / sealed apart / least stored size', bounds.least, 2 * TAG);
  same('independent / sealed apart / most stored size', bounds.most, most);
  same('independent / sealed apart / the bounds are allowed', allowed(bounds.least) && allowed(bounds.most), true);
  same('independent / sealed apart / sizes outside the bounds', bounds.outside.some(allowed), false);
}

// Previews (crates/core/tests/vectors/v1-previews.json): their keys, what is kept of a picture an
// encoder wrote, what is sealed, and what a reader refuses.

const previews = JSON.parse(readFileSync(`${root}crates/core/tests/vectors/v1-previews.json`, 'utf8'));
const PREVIEW = 16_384;
const unb64 = (text) => new Uint8Array(Buffer.from(text, 'base64url'));
const four = (value) => new Uint8Array([value >>> 24, value >>> 16, value >>> 8, value]);
const small = (width, height) => width > 0 && width <= 512 && height > 0 && height <= 512;

const previewKey = (previewsKey, id, slot) =>
  new Uint8Array(hkdfSync('sha512', previewsKey, new Uint8Array(0), concat(Buffer.from('runedrop/v1/preview\0'), id, four(slot)), 32));

async function sealPreview(key, nonce, picture) {
  const plain = new Uint8Array(PREVIEW - 12 - TAG);
  plain.set(four(picture.length));
  plain.set(picture, 4);
  return concat(nonce, await aesSeal(await aesKey(key), nonce, plain, Buffer.from('runedrop/v1/preview\0')));
}

/** The chunks of a WebP: name, body, and all of it with its padding. Null for a broken one. */
function webpChunks(bytes) {
  const view = Buffer.from(bytes);
  if (view.length < 12 || view.toString('latin1', 0, 4) !== 'RIFF' || view.toString('latin1', 8, 12) !== 'WEBP' || view.readUInt32LE(4) !== view.length - 8) return null;
  const chunks = [];
  for (let at = 12; at < view.length; ) {
    if (at + 8 > view.length) return null;
    const length = view.readUInt32LE(at + 4);
    const end = at + 8 + length + (length % 2);
    if (end > view.length) return null;
    chunks.push({ name: view.toString('latin1', at, at + 4), body: view.subarray(at + 8, at + 8 + length), whole: view.subarray(at, end) });
    at = end;
  }
  return chunks;
}

/** The segments of a JPEG up to its end, each scan with its data. Null for a broken one. */
function jpegSegments(bytes) {
  const view = Buffer.from(bytes);
  const segments = [];
  if (view.length < 4 || view.readUInt16BE(0) !== 0xffd8) return null;
  for (let at = 2; at + 2 <= view.length; ) {
    if (view[at] !== 0xff) return null;
    const marker = view[at + 1];
    if (marker === 0xd9) return { segments, after: view.length - at - 2 };
    if (at + 4 > view.length) return null;
    let end = at + 2 + view.readUInt16BE(at + 2);
    const body = view.subarray(at + 4, end);
    if (marker === 0xda) while (end < view.length && !(view[end] === 0xff && view[end + 1] !== 0 && !(view[end + 1] >= 0xd0 && view[end + 1] <= 0xd7))) end += 1;
    if (end > view.length) return null;
    segments.push({ marker, body, whole: view.subarray(at, end) });
    at = end;
  }
  return null;
}

const DRAWN = [0xe0, 0xee, 0xdb, 0xc4, 0xdd, 0xc0, 0xc1, 0xc2, 0xda];

/** What is kept of a picture that an encoder wrote. Null for one that no preview is made of. */
function cleanPicture(bytes) {
  const chunks = webpChunks(bytes);
  if (chunks) {
    // The one lossy picture, without what stands around it. Not with transparency, not lossless, not moving.
    const pictures = chunks.filter(({ name }) => name === 'VP8 ');
    const header = chunks.find(({ name }) => name === 'VP8X');
    if (pictures.length !== 1 || chunks.some(({ name }) => name === 'VP8L' || name === 'ALPH') || (header && (header.body[0] & 0x02) !== 0)) return null;
    const length = Buffer.alloc(4);
    length.writeUInt32LE(pictures[0].whole.length + 4);
    return concat(Buffer.from('RIFF'), length, Buffer.from('WEBP'), pictures[0].whole);
  }
  const { segments } = jpegSegments(bytes);
  return concat([0xff, 0xd8], ...segments.filter(({ marker }) => DRAWN.includes(marker)).map(({ whole }) => whole), [0xff, 0xd9]);
}

/** The type and size of a picture a preview may be, or null. */
function pictureOf(bytes) {
  const chunks = webpChunks(bytes);
  if (chunks) {
    // One lossy picture and no other chunk.
    if (chunks.length !== 1 || chunks[0].name !== 'VP8 ' || chunks[0].body.length < 10) return null;
    const { body } = chunks[0];
    if ((body[0] & 1) !== 0 || body[3] !== 0x9d || body[4] !== 0x01 || body[5] !== 0x2a) return null;
    const [width, height] = [body.readUInt16LE(6), body.readUInt16LE(8)];
    return small(width, height) ? { type: 'image/webp', width, height } : null;
  }
  const found = jpegSegments(bytes);
  if (!found || found.after !== 0 || found.segments.some(({ marker }) => !DRAWN.includes(marker))) return null;
  const frames = found.segments.filter(({ marker }) => marker >= 0xc0 && marker <= 0xc2);
  if (frames.length !== 1 || !found.segments.some(({ marker }) => marker === 0xda)) return null;
  const [height, width] = [frames[0].body.readUInt16BE(1), frames[0].body.readUInt16BE(3)];
  return small(width, height) ? { type: 'image/jpeg', width, height } : null;
}

const slotsFor = (marked) => 2 ** Math.ceil(Math.log2(marked));
const mostSlots = (stored) => 2 ** Math.floor(Math.log2(Math.min(1024, Math.max(1, Math.floor(stored / PREVIEW)))));

same('independent / previews / protocol version', previews.protocol, 1);
for (const p of previews.pictures) {
  const at = `independent / previews / ${p.what} /`;
  const cleaned = cleanPicture(unb64(p.encoded));
  same(`${at} what is kept`, b64url(cleaned), p.cleaned);
  same(`${at} what it is`, JSON.stringify(pictureOf(cleaned)), JSON.stringify({ type: p.type, width: p.width, height: p.height }));
}
for (const p of previews.refused.pictures) same(`independent / previews / refused: ${p.what}`, pictureOf(unb64(p.picture)), null);
for (const p of previews.refused.encoded) same(`independent / previews / not made of: ${p.what}`, cleanPicture(unb64(p.encoded)), null);
for (const row of previews.rows.slots) same(`independent / previews / slots for ${row.marked}`, slotsFor(row.marked), row.slots);
for (const row of previews.rows.most) same(`independent / previews / most in ${row.stored} bytes`, mostSlots(row.stored), row.most);
for (const p of previews.transfers) {
  const t = vectors.transfers[p.transfer];
  const at = `independent / previews / ${t.name} /`;
  const key = derived[p.transfer].previews;
  same(`${at} previews key`, hex(key), p.previews_key);
  for (const s of p.sealed) {
    const own = previewKey(key, unhex(t.id), s.slot);
    same(`${at} key of slot ${s.slot}`, hex(own), s.preview_key);
    const picture = s.picture === null ? new Uint8Array(0) : unb64(previews.pictures[s.picture].cleaned);
    const sealed = await sealPreview(own, unhex(s.nonce), picture);
    same(`${at} slot ${s.slot}, sealed length`, sealed.length, s.sealed_length);
    same(`${at} slot ${s.slot}, sealed SHA-256`, hex(sha256(sealed)), s.sealed_sha256);
  }
}
for (const m of previews.manifests) {
  const t = vectors.transfers[m.transfer];
  const at = `independent / previews / ${m.what} /`;
  same(`${at} manifest`, hex(await sealManifest(derived[m.transfer].meta, unhex(t.id), unhex(m.nonce), m.json)), m.sealed);
  let next = 0;
  same(`${at} slots`, JSON.stringify(JSON.parse(m.json).files.map((file) => (file.preview ? next++ : null))), JSON.stringify(m.slots));
}

// Accounts (crates/core/tests/vectors/v1-account.json): keys derived from a password and from a
// recovery code, the wrapped vault key, and sealed vault items.

const accounts = JSON.parse(readFileSync(`${root}crates/core/tests/vectors/v1-account.json`, 'utf8'));

const BASE32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
function codeText(bytes) {
  let bits = '';
  for (const byte of bytes) bits += byte.toString(2).padStart(8, '0');
  bits = bits.padEnd(Math.ceil(bits.length / 5) * 5, '0');
  const symbols = bits.match(/.{5}/g).map((five) => BASE32[parseInt(five, 2)]);
  return symbols.join('').match(/.{1,4}/g).join('-');
}

const sealBox = async (key, nonce, aad, plaintext) => concat(nonce, await aesSeal(await aesKey(key), nonce, plaintext, aad));
const wrapAad = (slot, account) => concat(Buffer.from('runedrop/v1/vault-key\0'), [slot], account);

function sealItem(itemKey, account, item, nonce, text) {
  const body = Buffer.from(text, 'utf8');
  const padded = new Uint8Array(Math.ceil((4 + body.length) / 256) * 256);
  new DataView(padded.buffer).setUint32(0, body.length);
  padded.set(body, 4);
  return sealBox(itemKey, nonce, concat(Buffer.from('runedrop/v1/vault-item\0'), account, item), padded);
}

same('independent / accounts / protocol version', accounts.protocol, 1);
for (const a of accounts.accounts) {
  const at = `independent / account "${a.name}" /`;
  const id = unhex(a.id);
  const vaultKey = unhex(a.vault_key);
  same(`${at} id text`, b64url(id), a.id_text);

  if (a.by_password) {
    const p = a.by_password;
    const salt = unhex(p.salt);
    same(`${at} NFKC`, p.password.normalize('NFKC'), p.password_nfkc);
    const stretched = stretch(p.password.normalize('NFKC'), salt);
    const loginProof = kdf(stretched, 'account-login', salt);
    const passwordKey = kdf(stretched, 'account-password-key', salt);
    same(`${at} Argon2id`, hex(stretched), p.password_stretched);
    same(`${at} login proof`, hex(loginProof), p.login_proof);
    same(`${at} login verifier`, hex(verifier(loginProof)), p.login_verifier);
    same(`${at} password key`, hex(passwordKey), p.password_key);
    same(`${at} vault key wrapped by the password`, hex(await sealBox(passwordKey, unhex(p.nonce), wrapAad(1, id), vaultKey)), p.wrapped_vault_key);
  }

  const r = a.by_recovery;
  const recoveryKey = kdf(unhex(r.code), 'account-recovery-key', id);
  same(`${at} recovery code text`, codeText(unhex(r.code)), r.code_text);
  same(`${at} recovery key`, hex(recoveryKey), r.recovery_key);
  same(`${at} vault key wrapped by the recovery code`, hex(await sealBox(recoveryKey, unhex(r.nonce), wrapAad(2, id), vaultKey)), r.wrapped_vault_key);

  // The copy of the vault key the service keeps, wrapped with a key from the installation secret.
  const s = a.by_service;
  const keptKey = kdf(unhex(s.secret), 'account-kept-key', id);
  same(`${at} installation secret text`, b64url(unhex(s.secret)), s.secret_text);
  same(`${at} kept key`, hex(keptKey), s.kept_key);
  same(`${at} vault key kept by the service`, hex(await sealBox(keptKey, unhex(s.nonce), wrapAad(3, id), vaultKey)), s.wrapped_vault_key);

  const itemKey = kdf(vaultKey, 'vault-item', id);
  same(`${at} item key`, hex(itemKey), a.item_key);
  for (const [i, item] of a.items.entries()) {
    same(`${at} item ${i}`, hex(await sealItem(itemKey, id, unhex(item.id), unhex(item.nonce), item.text)), item.sealed);
  }
  // Item ids for things with a public name: two KDF steps, truncated to 16 bytes.
  const idKey = kdf(vaultKey, 'vault-item-id', id);
  for (const [i, named] of a.item_ids.entries()) {
    same(`${at} item id ${i}`, hex(kdf(idKey, 'vault-item-name', unhex(named.name)).subarray(0, 16)), named.id);
  }
  // Ids of the account's fixed places: the same steps with a different label.
  for (const [i, placed] of a.place_ids.entries()) {
    same(`${at} place id ${i}`, hex(kdf(idKey, 'vault-item-place', unhex(placed.place)).subarray(0, 16)), placed.id);
  }
}

// API keys (crates/core/tests/vectors/v1-api-key.json): the key text, its auth token and wrapping
// key, the vault key and inbox wrapped for it, and notes sealed to the inbox with Node's X25519.

const apiKeys = JSON.parse(readFileSync(`${root}crates/core/tests/vectors/v1-api-key.json`, 'utf8'));

// Raw X25519 keys behind the DER prefix Node imports: PKCS #8 for a secret key, SPKI for a public.
const x25519Secret = (raw) => createPrivateKey({ key: concat(unhex('302e020100300506032b656e04220420'), raw), format: 'der', type: 'pkcs8' });
const x25519Public = (raw) => createPublicKey({ key: concat(unhex('302a300506032b656e032100'), raw), format: 'der', type: 'spki' });
const publicOf = (secret) => new Uint8Array(createPublicKey(x25519Secret(secret)).export({ format: 'der', type: 'spki' }).subarray(-32));
const agree = (secret, theirs) => new Uint8Array(diffieHellman({ privateKey: x25519Secret(secret), publicKey: x25519Public(theirs) }));

async function sealNote(account, inbox, ephemeral, nonce, text) {
  const sender = publicOf(ephemeral);
  const key = kdf(concat(agree(ephemeral, inbox), sender, inbox), 'inbox-note', account);
  const body = Buffer.from(text, 'utf8');
  const padded = new Uint8Array(Math.ceil((4 + body.length) / 256) * 256);
  new DataView(padded.buffer).setUint32(0, body.length);
  padded.set(body, 4);
  return concat(sender, await sealBox(key, nonce, concat(Buffer.from('runedrop/v1/inbox-note\0'), account), padded));
}

same('independent / API keys / protocol version', apiKeys.protocol, 1);
for (const k of apiKeys.keys) {
  const at = `independent / API key "${k.name}" /`;
  const account = unhex(k.account);
  const id = unhex(k.id);
  const secret = unhex(k.secret);
  const check = sha256(Buffer.from('runedrop/v1/api-key\0'), id, secret).subarray(0, 4);
  same(`${at} check`, hex(check), k.check);
  same(`${at} text`, `rdk_${b64url(concat(id, secret, check))}`, k.text);
  const authToken = kdf(secret, 'api-key-auth', id);
  same(`${at} auth token`, hex(authToken), k.auth_token);
  same(`${at} auth verifier`, hex(verifier(authToken)), k.auth_verifier);
  const wrappingKey = kdf(secret, 'api-key-wrap', id);
  same(`${at} wrapping key`, hex(wrappingKey), k.wrapping_key);
  same(`${at} vault key wrapped for it`, hex(await sealBox(wrappingKey, unhex(k.wrap_nonce), wrapAad(4, account), unhex(k.vault_key))), k.wrapped_vault_key);
  const inboxSecret = kdf(unhex(k.vault_key), 'vault-inbox', account);
  same(`${at} inbox secret`, hex(inboxSecret), k.inbox_secret);
  same(`${at} inbox public key`, hex(publicOf(inboxSecret)), k.inbox_public);
  const inboxAad = concat(Buffer.from('runedrop/v1/api-key-inbox\0'), account, id);
  same(`${at} inbox sealed for it`, hex(await sealBox(wrappingKey, unhex(k.inbox_nonce), inboxAad, unhex(k.inbox_public))), k.sealed_inbox);
  for (const [i, note] of k.notes.entries()) {
    same(`${at} note ${i}`, hex(await sealNote(account, unhex(k.inbox_public), unhex(note.ephemeral), unhex(note.nonce), note.text)), note.sealed);
  }
}

const independentChecks = checks;

// ---------------------------------------------------------------- part 2: the WebAssembly build

// Needs the site's build of the core, from `npm run wasm`. Pass `--no-wasm` to skip this part,
// for example in a checkout without the website.
if (!process.argv.includes('--no-wasm')) {
  const wasm = await import(new URL('../apps/web/src/wasm/runedrop_core.js', import.meta.url));
  wasm.initSync({ module: readFileSync(`${root}apps/web/src/wasm/runedrop_core_bg.wasm`) });

  function code(run) {
    try {
      run();
      return 'no error';
    } catch (error) {
      return error.message;
    }
  }

  same('wasm / protocol version', wasm.protocolVersion(), vectors.protocol);
  same('wasm / chunk nonce', hex(wasm.chunkNonce(7, true)), hex(chunkNonce(7, true)));
  same('wasm / sealed length of 50 GiB', wasm.sealedLength(50 * 2 ** 30), 50 * 2 ** 30 + 51_200 * 16);
  same('wasm / sealed length of 100 GiB', wasm.sealedLength(100 * 2 ** 30), 100 * 2 ** 30 + 102_400 * 16);
  same('wasm / plaintext length', wasm.plaintextLength(2 * (CHUNK + TAG) + 123 + TAG), 2 * CHUNK + 123);
  same('wasm / over the size limit', code(() => wasm.sealedLength(100 * 2 ** 30 + 1)), 'too-large');
  same('wasm / impossible stored size', code(() => wasm.plaintextLength(15)), 'invalid-length');
  same('wasm / damaged link key', code(() => wasm.parseKey('not-a-key')), 'invalid-link');

  // Proof of work: the first 8-byte big-endian counter whose digest starts with the required
  // number of zero bits. Solved here with Node's SHA-256 and compared with the wasm solver.
  function solveWork(challenge, bits) {
    for (let n = 0; ; n += 1) {
      const nonce = Buffer.alloc(8);
      nonce.writeBigUInt64BE(BigInt(n));
      const digest = sha256(Buffer.from('runedrop/v1/pow\0'), challenge, nonce);
      if (digest.readUInt32BE(0) >>> (32 - bits) === 0) return nonce;
    }
  }
  same('wasm / proof of work', hex(wasm.solveChallenge(Buffer.from('runedrop'), 16)), hex(solveWork(Buffer.from('runedrop'), 16)));
  same('wasm / proof of work, another challenge', hex(wasm.solveChallenge(Buffer.from('another challenge'), 12)), hex(solveWork(Buffer.from('another challenge'), 12)));
  same('wasm / proof of work beyond the bound', code(() => wasm.solveChallenge(Buffer.from('x'), 33)), 'too-large');
  {
    // Incremental fingerprint vs. Node's SHA-256, fed in pieces that cross 64-byte block edges.
    const data = pattern(300_000);
    const fingerprint = new wasm.Fingerprint();
    for (const [from, to] of [[0, 0], [0, 1], [1, 64], [64, 191], [191, 100_000], [100_000, 300_000]]) {
      fingerprint.update(data.subarray(from, to));
    }
    same('wasm / fingerprint in pieces', hex(fingerprint.finish()), hex(sha256(data)));
    same('wasm / fingerprint of nothing', hex(new wasm.Fingerprint().finish()), hex(sha256(new Uint8Array(0))));
  }
  same('wasm / link key of another version', code(() => wasm.parseKey(b64url(concat([2], new Uint8Array(32))))), 'unsupported-version');

  for (const [n, t] of vectors.transfers.entries()) {
    const at = `wasm / ${t.name} /`;
    const id = unhex(t.id);
    const secret = unhex(t.secret);
    same(`${at} format id`, wasm.formatId(id), t.link_id);
    same(`${at} parse id`, hex(wasm.parseId(t.link_id)), t.id);
    same(`${at} format key`, wasm.formatKey(secret), t.link_key);
    same(`${at} parse key`, hex(wasm.parseKey(`#${t.link_key}`)), t.secret);
    same(`${at} auth token without keys`, hex(wasm.authToken(id, secret)), t.auth_token);

    // Pass the password unnormalised: the binding has to apply NFKC itself.
    const keys = new wasm.TransferKeys(id, secret, t.password ?? undefined);
    same(`${at} auth token`, hex(keys.authToken), t.auth_token);
    same(`${at} password proof`, keys.passwordProof ? hex(keys.passwordProof) : null, t.password_proof);
    same(`${at} content key`, hex(keys.contentKey), t.content_key);
    same(`${at} key check`, hex(wasm.keyCheck(keys.contentKey)), t.key_check);

    for (const c of vectors.chunks.filter((c) => c.transfer === n)) {
      same(`${at} seal chunk ${c.index}`, hex(keys.sealChunk(c.index, c.last, unhex(c.plaintext))), c.sealed);
      same(`${at} open chunk ${c.index}`, hex(keys.openChunk(c.index, c.last, unhex(c.sealed))), c.plaintext);
      same(`${at} chunk ${c.index} at the wrong position`, code(() => keys.openChunk(c.index + 1, c.last, unhex(c.sealed))), c.plaintext ? 'decrypt' : 'invalid-length');
    }
    // A full-size chunk sealed by WebCrypto opens in Rust, and both seal it to the same bytes.
    const browserKey = await aesKey(keys.contentKey);
    const full = await aesSeal(browserKey, chunkNonce(0, false), pattern(CHUNK));
    same(`${at} Rust opens a full chunk sealed by WebCrypto`, hex(sha256(keys.openChunk(0, false, full))), hex(sha256(pattern(CHUNK))));
    same(`${at} WebCrypto and Rust seal a full chunk identically`, hex(sha256(keys.sealChunk(0, false, pattern(CHUNK)))), hex(sha256(full)));

    const m = vectors.manifests.find((m) => m.transfer === n);
    same(`${at} seal manifest`, hex(keys.sealManifest(m.json, unhex(m.nonce))), m.sealed);
    same(`${at} open manifest`, keys.openManifest(unhex(m.sealed)), m.json);
    const damaged = unhex(m.sealed);
    damaged[20] ^= 1;
    same(`${at} damaged manifest`, code(() => keys.openManifest(damaged)), 'decrypt');
    same(`${at} unsafe file name`, code(() => keys.sealManifest(m.json.replace('notes.txt', '../notes.txt'), unhex(m.nonce))), 'invalid-manifest');

    if (t.password !== null) {
      const wrong = new wasm.TransferKeys(id, secret, `${t.password}x`);
      same(`${at} wrong password, same auth token`, hex(wrong.authToken), t.auth_token);
      same(`${at} wrong password cannot open the manifest`, code(() => wrong.openManifest(unhex(m.sealed))), 'decrypt');
      same(`${at} empty password`, code(() => new wasm.TransferKeys(id, secret, '')), 'empty-password');
      wrong.free();
    }
    keys.free();
  }

  for (const [n, a] of apart.transfers.entries()) {
    const at = `wasm / sealed apart, ${a.name} /`;
    const t = vectors.transfers[a.transfer];
    const id = unhex(a.id);
    const keys = new wasm.TransferKeys(id, unhex(t.secret), t.password ?? undefined);
    const contentKey = keys.contentKey;
    same(`${at} content key`, hex(contentKey), a.content_key);
    const sizes = a.files.map((file) => file.size);
    for (const entry of [...a.files, ...a.spare]) {
      const key = wasm.fileKey(contentKey, id, entry.position);
      same(`${at} file key ${entry.position}`, hex(key), entry.file_key);
      same(`${at} key check of file key ${entry.position}`, hex(wasm.keyCheck(key)), entry.key_check);
    }
    // A stream sealed by WebCrypto under a file key from Rust is the one the vectors hold.
    const second = a.files[1];
    const browserKey = await aesKey(wasm.fileKey(contentKey, id, second.position));
    same(`${at} WebCrypto seals the empty file under its key from Rust`, hex(await sealStream(browserKey, pattern(second.size))), second.sealed);

    const leaves = wasm.listLeaves(contentKey, id, Float64Array.from(sizes));
    same(`${at} leaves, length`, leaves.length, LEAVES * 32);
    same(`${at} leaves, SHA-256`, hex(sha256(leaves)), a.leaves_sha256);
    same(`${at} leaves are those of the independent implementation`, hex(sha256(leaves)), hex(sha256(leavesOf(contentKey, id, sizes))));
    same(`${at} list check`, hex(wasm.listCheck(leaves)), a.list_check);
    const changed = Uint8Array.from(leaves);
    changed[LEAVES * 32 - 1] ^= 1;
    same(`${at} list check of a changed spare leaf`, hex(wasm.listCheck(changed)) === a.list_check, false);
    same(`${at} leaves of another order`, hex(wasm.listCheck(wasm.listLeaves(contentKey, id, Float64Array.from(sizes).reverse()))) === a.list_check, false);

    const m = a.manifest;
    same(`${at} seal manifest`, hex(keys.sealManifest(m.json, unhex(m.nonce))), m.sealed);
    same(`${at} open manifest`, keys.openManifest(unhex(m.sealed)), m.json);
    same(`${at} the manifest says version 2`, JSON.parse(keys.openManifest(unhex(m.sealed))).v, 2);

    if (n === apart.refused.transfer) {
      for (const r of apart.refused.manifests) {
        same(`${at} refused: manifest, ${r.what}`, code(() => keys.sealManifest(r.json, unhex(m.nonce))), 'invalid-manifest');
      }
      same(`${at} file key at a position no list has`, code(() => wasm.fileKey(contentKey, id, LEAVES)), 'invalid-length');
      same(`${at} file key at a position below 0`, code(() => wasm.fileKey(contentKey, id, -1)), 'invalid-length');
      same(`${at} file key at a position between two`, code(() => wasm.fileKey(contentKey, id, 0.5)), 'invalid-length');
      same(`${at} file key from a key cut short`, code(() => wasm.fileKey(contentKey.subarray(1), id, 0)), 'invalid-length');
      same(`${at} file key for an id cut short`, code(() => wasm.fileKey(contentKey, id.subarray(1), 0)), 'invalid-length');
      same(`${at} leaves of one file`, code(() => wasm.listLeaves(contentKey, id, Float64Array.of(5))), 'invalid-length');
      same(`${at} leaves of no file`, code(() => wasm.listLeaves(contentKey, id, new Float64Array(0))), 'invalid-length');
      same(`${at} leaves of 1001 files`, code(() => wasm.listLeaves(contentKey, id, new Float64Array(1001))), 'invalid-length');
      same(`${at} leaves of 1000 files`, wasm.listLeaves(contentKey, id, new Float64Array(1000)).length, LEAVES * 32);
      same(`${at} leaves of more than a transfer holds`, code(() => wasm.listLeaves(contentKey, id, Float64Array.of(100 * 2 ** 30, 1))), 'too-large');
      same(`${at} leaves of a size that is no whole number`, code(() => wasm.listLeaves(contentKey, id, Float64Array.of(5, 0.5))), 'invalid-length');
      same(`${at} leaves of a size below 0`, code(() => wasm.listLeaves(contentKey, id, Float64Array.of(5, -1))), 'invalid-length');
      same(`${at} leaves of a size that is no number`, code(() => wasm.listLeaves(contentKey, id, Float64Array.of(5, NaN))), 'invalid-length');
      same(`${at} list check of a list cut short`, code(() => wasm.listCheck(leaves.subarray(1))), 'invalid-length');
      same(`${at} list check of one leaf`, code(() => wasm.listCheck(leaves.subarray(0, 32))), 'invalid-length');
      same(`${at} list check of a leaf too many`, code(() => wasm.listCheck(concat(leaves, new Uint8Array(32)))), 'invalid-length');
    }
    keys.free();
  }

  for (const p of previews.transfers) {
    const t = vectors.transfers[p.transfer];
    const at = `wasm / previews / ${t.name} /`;
    const keys = new wasm.TransferKeys(unhex(t.id), unhex(t.secret), t.password ?? undefined);
    for (const s of p.sealed) {
      const key = keys.previewKey(s.slot);
      same(`${at} key of slot ${s.slot}`, hex(key), s.preview_key);
      const picture = s.picture === null ? undefined : previews.pictures[s.picture];
      const sealed = wasm.sealPreview(key, picture && unb64(picture.encoded), unhex(s.nonce));
      same(`${at} slot ${s.slot}, sealed SHA-256`, hex(sha256(sealed)), s.sealed_sha256);
      // One that the independent implementation sealed opens here.
      const other = await sealPreview(key, unhex(s.nonce), picture ? unb64(picture.cleaned) : new Uint8Array(0));
      const opened = wasm.openPreview(key, other);
      same(`${at} slot ${s.slot}, opened`, opened && b64url(opened.bytes), picture?.cleaned);
      same(`${at} slot ${s.slot}, what it is`, opened && `${opened.kind} ${opened.width} ${opened.height}`, picture && `${picture.type} ${picture.width} ${picture.height}`);
      opened?.free();
      same(`${at} slot ${s.slot}, in another`, code(() => wasm.openPreview(keys.previewKey((s.slot + 1) % 1024), other)), 'decrypt');
      same(`${at} slot ${s.slot}, cut short`, code(() => wasm.openPreview(key, other.subarray(1))), 'invalid-length');
    }
    const key = keys.previewKey(0);
    for (const r of previews.refused.pictures) {
      const sealed = await sealPreview(key, new Uint8Array(12), unb64(r.picture));
      same(`${at} refused: ${r.what}`, code(() => wasm.openPreview(key, sealed)), 'invalid-preview');
    }
    same(`${at} a GIF is not sealed`, code(() => wasm.sealPreview(key, Buffer.from('GIF89a'), new Uint8Array(12))), 'invalid-preview');
    for (const r of previews.refused.encoded) same(`${at} not sealed: ${r.what}`, code(() => wasm.sealPreview(key, unb64(r.encoded), new Uint8Array(12))), 'invalid-preview');
    same(`${at} a slot no transfer has`, code(() => keys.previewKey(1024)), 'invalid-length');
    keys.free();
  }
  for (const m of previews.manifests) {
    const t = vectors.transfers[m.transfer];
    const keys = new wasm.TransferKeys(unhex(t.id), unhex(t.secret), t.password ?? undefined);
    same(`wasm / previews / ${m.what} / open manifest`, keys.openManifest(unhex(m.sealed)), m.json);
    same(`wasm / previews / ${m.what} / seal manifest`, hex(keys.sealManifest(m.json, unhex(m.nonce))), m.sealed);
    for (const r of previews.refused.manifests) same(`wasm / previews / refused: ${r.what}`, code(() => keys.sealManifest(r.json, unhex(m.nonce))), 'invalid-manifest');
    keys.free();
  }
  for (const row of previews.rows.slots) same(`wasm / previews / slots for ${row.marked}`, wasm.previewSlots(row.marked), row.slots);
  for (const row of previews.rows.most) same(`wasm / previews / most in ${row.stored} bytes`, wasm.mostPreviews(row.stored), row.most);

  for (const a of accounts.accounts) {
    const at = `wasm / account "${a.name}" /`;
    const id = unhex(a.id);
    const elsewhere = unhex(a.id).fill(0xee, 0, 1);
    const vaultKey = unhex(a.vault_key);
    same(`${at} id text`, wasm.formatId(id), a.id_text);

    const r = a.by_recovery;
    const recovery = new wasm.RecoveryCode(unhex(r.code));
    same(`${at} recovery code text`, recovery.text, r.code_text);
    same(`${at} wrap with the recovery code`, hex(recovery.wrapVaultKey(id, vaultKey, unhex(r.nonce))), r.wrapped_vault_key);
    same(`${at} unwrap with the recovery code`, hex(recovery.unwrapVaultKey(id, unhex(r.wrapped_vault_key))), a.vault_key);
    // Typed back in lower case, with spaces instead of hyphens.
    const typed = wasm.RecoveryCode.parse(` ${r.code_text.toLowerCase().replaceAll('-', ' ')} `);
    same(`${at} recovery code typed back`, hex(typed.unwrapVaultKey(id, unhex(r.wrapped_vault_key))), a.vault_key);
    same(`${at} recovery code on another account`, code(() => typed.unwrapVaultKey(elsewhere, unhex(r.wrapped_vault_key))), 'decrypt');
    same(`${at} not a recovery code`, code(() => wasm.RecoveryCode.parse(r.code_text.slice(0, -1))), 'invalid-recovery-code');
    same(`${at} recovery code with a wrong character`, code(() => wasm.RecoveryCode.parse(r.code_text.replace(/[A-Z]/, '9'))), 'invalid-recovery-code');
    const otherCode = new wasm.RecoveryCode(unhex(r.code).fill(0xee, 0, 1));
    same(`${at} another recovery code`, code(() => otherCode.unwrapVaultKey(id, unhex(r.wrapped_vault_key))), 'decrypt');
    otherCode.free();

    if (a.by_password) {
      const p = a.by_password;
      const salt = unhex(p.salt);
      // Unnormalised again: the binding applies NFKC.
      const keys = new wasm.PasswordKeys(p.password, salt);
      same(`${at} login proof`, hex(keys.loginProof), p.login_proof);
      same(`${at} wrap with the password`, hex(keys.wrapVaultKey(id, vaultKey, unhex(p.nonce))), p.wrapped_vault_key);
      same(`${at} unwrap with the password`, hex(keys.unwrapVaultKey(id, unhex(p.wrapped_vault_key))), a.vault_key);
      same(`${at} password on another account`, code(() => keys.unwrapVaultKey(elsewhere, unhex(p.wrapped_vault_key))), 'decrypt');
      same(`${at} the password does not open the recovery copy`, code(() => keys.unwrapVaultKey(id, unhex(r.wrapped_vault_key))), 'decrypt');
      same(`${at} the recovery code does not open the password copy`, code(() => recovery.unwrapVaultKey(id, unhex(p.wrapped_vault_key))), 'decrypt');
      same(`${at} a wrapped key cut short`, code(() => keys.unwrapVaultKey(id, unhex(p.wrapped_vault_key).subarray(1))), 'invalid-length');
      const wrong = new wasm.PasswordKeys(`${p.password}x`, salt);
      same(`${at} wrong password, another proof`, hex(wrong.loginProof) === p.login_proof, false);
      same(`${at} wrong password cannot unwrap`, code(() => wrong.unwrapVaultKey(id, unhex(p.wrapped_vault_key))), 'decrypt');
      same(`${at} empty password`, code(() => new wasm.PasswordKeys('', salt)), 'empty-password');
      same(`${at} salt of the wrong length`, code(() => new wasm.PasswordKeys(p.password, salt.subarray(1))), 'invalid-length');
      wrong.free();
      keys.free();
    }
    typed.free();
    recovery.free();

    const vault = new wasm.Vault(id, vaultKey);
    const otherVault = new wasm.Vault(elsewhere, vaultKey);
    for (const [i, item] of a.items.entries()) {
      const text = Buffer.from(item.text, 'utf8');
      same(`${at} seal item ${i}`, hex(vault.sealItem(unhex(item.id), unhex(item.nonce), text)), item.sealed);
      same(`${at} open item ${i}`, Buffer.from(vault.openItem(unhex(item.id), unhex(item.sealed))).toString('utf8'), item.text);
      same(`${at} item ${i} in another item's place`, code(() => vault.openItem(unhex(item.id).fill(0xee, 0, 1), unhex(item.sealed))), 'decrypt');
      same(`${at} item ${i} in another account`, code(() => otherVault.openItem(unhex(item.id), unhex(item.sealed))), 'decrypt');
    }
    same(`${at} item too large`, code(() => vault.sealItem(new Uint8Array(16), new Uint8Array(12), new Uint8Array(16 * 1024 + 1))), 'too-large');
    // Lengths whose sum wraps around in 32 bits must be refused, not matched and then sliced.
    same(`${at} item lengths that wrap around`, code(() => vault.openItems(new Uint8Array(32), new Uint8Array(0), new Uint32Array([0xffffffff, 1]))), 'invalid-length');
    same(`${at} item names that do not match the lengths`, code(() => vault.openNamedItems(new Uint8Array(15), new Uint8Array(0), new Uint32Array([0]))), 'invalid-length');
    for (const [i, named] of a.item_ids.entries()) {
      same(`${at} item id ${i}`, hex(vault.itemId(unhex(named.name))), named.id);
      same(`${at} item id ${i} in another account`, hex(otherVault.itemId(unhex(named.name))) === named.id, false);
    }
    same(`${at} item id for a name of the wrong length`, code(() => vault.itemId(new Uint8Array(15))), 'invalid-length');
    for (const [i, placed] of a.place_ids.entries()) {
      same(`${at} place id ${i}`, hex(vault.placeId(unhex(placed.place))), placed.id);
      same(`${at} place id ${i} is not where an item of that name is`, hex(vault.itemId(unhex(placed.place))) === placed.id, false);
      same(`${at} place id ${i} in another account`, hex(otherVault.placeId(unhex(placed.place))) === placed.id, false);
    }
    same(`${at} place id for a place of the wrong length`, code(() => vault.placeId(new Uint8Array(17))), 'invalid-length');
    otherVault.free();
    vault.free();
  }

  for (const k of apiKeys.keys) {
    const at = `wasm / API key "${k.name}" /`;
    const account = unhex(k.account);
    const elsewhere = unhex(k.account).fill(0xee, 0, 1);
    const vaultKey = unhex(k.vault_key);
    const made = new wasm.ApiKey(unhex(k.id), unhex(k.secret));
    same(`${at} text`, made.text, k.text);
    // Pasted back with the surrounding whitespace a terminal adds.
    const read = wasm.ApiKey.parse(`  ${k.text}\n`);
    same(`${at} id`, hex(read.id), k.id);
    same(`${at} auth token`, hex(read.authToken), k.auth_token);
    same(`${at} wrap the vault key`, hex(read.wrapVaultKey(account, vaultKey, unhex(k.wrap_nonce))), k.wrapped_vault_key);
    same(`${at} seal the inbox`, hex(read.sealInbox(account, unhex(k.inbox_public), unhex(k.inbox_nonce))), k.sealed_inbox);
    // What a client does with the key once it has it.
    same(`${at} unwrap the vault key`, hex(read.unwrapVaultKey(account, unhex(k.wrapped_vault_key))), k.vault_key);
    same(`${at} open the inbox`, hex(read.openInbox(account, unhex(k.sealed_inbox))), k.inbox_public);
    same(`${at} the inbox of another account`, code(() => read.openInbox(elsewhere, unhex(k.sealed_inbox))), 'decrypt');
    for (const [i, note] of k.notes.entries()) {
      const sealed = wasm.sealNote(account, unhex(k.inbox_public), unhex(note.ephemeral), unhex(note.nonce), Buffer.from(note.text, 'utf8'));
      same(`${at} seal note ${i}`, hex(sealed), note.sealed);
    }
    same(`${at} a note to a key of no use`, code(() => wasm.sealNote(account, new Uint8Array(32), unhex(k.notes[0].ephemeral), unhex(k.notes[0].nonce), new Uint8Array(1))), 'invalid-public-key');
    const last = k.text.at(-1) === 'A' ? 'B' : 'A';
    same(`${at} a character changed`, code(() => wasm.ApiKey.parse(k.text.slice(0, -1) + last)), 'invalid-api-key');
    same(`${at} cut short`, code(() => wasm.ApiKey.parse(k.text.slice(0, -1))), 'invalid-api-key');
    same(`${at} another prefix`, code(() => wasm.ApiKey.parse(k.text.replace('rdk_', 'rdx_'))), 'invalid-api-key');
    read.free();
    made.free();

    const inbox = new wasm.Inbox(account, vaultKey);
    same(`${at} inbox public key`, hex(inbox.publicKey), k.inbox_public);
    for (const [i, note] of k.notes.entries()) {
      same(`${at} open note ${i}`, Buffer.from(inbox.openNote(unhex(note.sealed))).toString('utf8'), note.text);
    }
    const other = new wasm.Inbox(elsewhere, vaultKey);
    same(`${at} a note in another account's inbox`, code(() => other.openNote(unhex(k.notes[0].sealed))), 'decrypt');
    same(`${at} a note cut short`, code(() => inbox.openNote(unhex(k.notes[0].sealed).subarray(0, 31))), 'invalid-length');
    other.free();
    inbox.free();
  }
}

// ---------------------------------------------------------------- result

if (failures.length > 0) {
  console.error(`${failures.length} of ${checks} checks FAILED:\n`);
  for (const failure of failures) console.error(`  ${failure}\n`);
  process.exit(1);
}
const built = checks - independentChecks;
console.log(`protocol v1: ${independentChecks} checks passed for the independent implementation, ${built > 0 ? `${built} for the WebAssembly build` : 'the WebAssembly build was not checked (--no-wasm)'}.`);
