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

export async function fetchBucketPayload(fetchSnapshot, responseBody, integrityError, url, options, base, record, direct) {
  const name = record.path;
  if (url.href !== new URL(name, base).href || !payloadName.test(name) ||
      record.decodedBytes >= bucketDecodedCutoff || direct.has(name)) {
    return fetchSnapshot(url, options);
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
