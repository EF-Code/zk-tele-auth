import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';
import { deflateRawSync, inflateRawSync } from 'node:zlib';

const lifetimeMs = 120_000;

function key() {
  const hex = process.env.PROOF_DOWNLOAD_KEY_HEX;
  if (!/^[0-9a-f]{64}$/.test(hex ?? '')) throw new Error('Missing download key');
  return Buffer.from(hex, 'hex');
}

// Only the verified public proof goes into the encrypted ticket. A different
// serverless instance can handle Telegram's HEAD and GET without a file store.
export function issueDownload(proofPayload, now = Date.now()) {
  if (!process.env.PROOF_DOWNLOAD_KEY_HEX) return undefined;
  const expiresAt = now + lifetimeMs;
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key(), iv);
  const body = deflateRawSync(JSON.stringify({ expiresAt, proofPayload }));
  const token = Buffer.concat([iv, cipher.update(body), cipher.final(), cipher.getAuthTag()]).toString('base64url');
  return { token, expiresAt };
}

export function openDownload(token, now = Date.now()) {
  if (!/^[A-Za-z0-9_-]{40,1900}$/.test(token ?? '')) return null;
  try {
    const bytes = Buffer.from(token, 'base64url');
    if (bytes.toString('base64url') !== token) return null;
    const cipher = createDecipheriv('aes-256-gcm', key(), bytes.subarray(0, 12));
    cipher.setAuthTag(bytes.subarray(-16));
    const data = Buffer.concat([cipher.update(bytes.subarray(12, -16)), cipher.final()]);
    const { expiresAt, proofPayload } = JSON.parse(inflateRawSync(data, { maxOutputLength: 8192 }));
    return expiresAt > now ? proofPayload : null;
  } catch {
    return null;
  }
}
