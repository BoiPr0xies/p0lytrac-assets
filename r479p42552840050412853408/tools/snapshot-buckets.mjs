// Browser transport for small, content-addressed snapshot payloads. A bucket
// starts with PTB1, then repeats [32-byte SHA-256, uint32 BE length, payload].
export const bucketMagic = 'PTB1';
export const bucketLimit = 64 * 1024;
export const bucketDecodedCutoff = 2048;
export const payloadName = /^[a-f0-9]{64}\.bin$/;

export function bucketPath(name) {
  return `buckets/${name.slice(0, 3)}.bin`;
}

export function* bucketEntries(bytes) {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  if (bytes.length < 40 || bytes.length > bucketLimit ||
      String.fromCharCode(...bytes.subarray(0, 4)) !== bucketMagic) {
    throw new Error('Invalid snapshot bucket');
  }
  for (let offset = 4; offset < bytes.length;) {
    if (offset + 36 > bytes.length) throw new Error('Truncated snapshot bucket entry');
    const name = Array.from(bytes.subarray(offset, offset + 32), byte => byte.toString(16).padStart(2, '0')).join('') + '.bin';
    const length = view.getUint32(offset + 32);
    offset += 36;
    if (!length || offset + length > bytes.length) throw new Error('Invalid snapshot bucket entry length');
    yield [name, bytes.subarray(offset, offset + length)];
    offset += length;
  }
}

const hex = bytes => Array.from(bytes, byte => byte.toString(16).padStart(2, '0')).join('');
const digest = async bytes => hex(new Uint8Array(await globalThis.crypto.subtle.digest('SHA-256', bytes)));
const payloadLimit = 2 * 1024 * 1024;

// One payload out of a CDN bucket, or null when the bucket is malformed or lacks the pinned bytes.
async function cdnBucketPayload(bytes, name) {
  try {
    const seen = new Set();
    let payload = null;
    for (const [entry, content] of bucketEntries(bytes)) {
      if (seen.has(entry) || bucketPath(entry) !== bucketPath(name)) return null;
      seen.add(entry);
      if (entry === name) payload = content;
    }
    return payload && await digest(payload) === name.slice(0, -4) ? payload.slice() : null;
  } catch { return null; }
}

// The CDN is an optional first source for pinned bytes; the mirror remains the complete fallback.
async function fromCdn(cdn, name, relative, kind, maxBytes, verify, init) {
  try {
    const found = await cdn.read(kind, relative, { fetch: init.fetch, init: init.options, maxBytes, verify });
    return found ? new Response(found.value) : null;
  } catch { return null; }
}

export async function fetchBucketPayload(fetchSnapshot, responseBody, integrityError, url, options, base, record, direct, cdn, fresh) {
  const name = record.path;
  const packaged = url.href === new URL(name, base).href && payloadName.test(name);
  if (!packaged || record.decodedBytes >= bucketDecodedCutoff || direct.has(name)) {
    if (packaged && cdn) {
      const payload = await fromCdn(cdn, name, name, 'bin', payloadLimit, async bytes => await digest(bytes) === name.slice(0, -4) ? bytes : null,
        { fetch: fetchSnapshot, options });
      if (payload) return payload;
      return fetchSnapshot(url, { ...options, signal: fresh() });
    }
    return fetchSnapshot(url, options);
  }
  if (cdn) {
    const payload = await fromCdn(cdn, name, bucketPath(name), 'bin', bucketLimit, bytes => cdnBucketPayload(bytes, name),
      { fetch: fetchSnapshot, options });
    if (payload) return payload;
    options = { ...options, signal: fresh() };
  }

  const response = await fetchSnapshot(new URL(bucketPath(name), base), { ...options, redirect: 'manual' });
  const rejectResponse = message => {
    void response.body?.cancel().catch(() => {});
    throw integrityError(message);
  };
  if (response.status === 404 || response.status === 410) {
    rejectResponse('Missing snapshot bucket');
  }
  if (response.type === 'opaqueredirect' || (response.status >= 300 && response.status < 400)) {
    rejectResponse('Redirected snapshot bucket');
  }
  if (!response.ok) {
    void response.body?.cancel().catch(() => {});
    return response;
  }
  if (response.status !== 200 || response.headers.get('content-type')?.split(';')[0].trim().toLowerCase() !== 'application/octet-stream' ||
      Number(response.headers.get('content-length')) > bucketLimit) {
    rejectResponse('Invalid snapshot bucket response');
  }

  // Bound the decoded body even if the host omits (or compresses) Content-Length.
  const buffer = new Uint8Array(bucketLimit);
  let length = 0;
  const reader = response.body?.getReader();
  if (!reader) throw integrityError('Missing snapshot bucket body');
  try {
    for (;;) {
      const { done, value } = await responseBody(reader, 'read');
      if (done) break;
      if (length + value.length > bucketLimit) throw integrityError('Snapshot bucket too large');
      buffer.set(value, length);
      length += value.length;
    }
  } finally {
    void reader.cancel().catch(() => {});
  }

  try {
    const seen = new Set();
    let payload;
    for (const [entry, bytes] of bucketEntries(buffer.subarray(0, length))) {
      if (seen.has(entry) || bucketPath(entry) !== bucketPath(name)) throw new Error('Invalid snapshot bucket key');
      seen.add(entry);
      if (entry === name) payload = bytes;
    }
    if (payload) return new Response(payload);
  } catch {
    throw integrityError('Malformed snapshot bucket');
  }
  throw integrityError('Missing snapshot bucket payload');
}

// Lookup shards are pinned by digest in the reader; the CDN may only supply bytes that match it.
export async function fetchPinnedShard(fetchSnapshot, url, options, expected, base, cdn, fresh) {
  const relative = url.href.startsWith(base.href) ? url.href.slice(base.href.length) : '';
  if (!cdn || !/^lookup-shards\/[a-f0-9]{2}\.json$/.test(relative) || !/^[a-f0-9]{64}$/.test(expected ?? '')) {
    return fetchSnapshot(url, options);
  }
  const shard = await fromCdn(cdn, relative, relative, 'json', 256 * 1024, async bytes => await digest(bytes) === expected ? bytes : null,
    { fetch: fetchSnapshot, options });
  return shard ?? fetchSnapshot(url, { ...options, signal: fresh() });
}
