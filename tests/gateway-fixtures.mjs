import { CryptoUtils } from '../dist/sdk/index.js';

export function signedInitData(botToken, authDate) {
  const params = new URLSearchParams({
    query_id: 'AAHdF6IQAAAAAN0XohDhrOrc',
    user: JSON.stringify({ id: 987654321, is_premium: false }),
    auth_date: String(authDate),
  });
  const dataCheck = [...params.entries()].sort(([a], [b]) => a.localeCompare(b)).map(([key, value]) => `${key}=${value}`).join('\n');
  const secretKey = CryptoUtils.hmacSha256('WebAppData', botToken);
  params.set('hash', CryptoUtils.hmacSha256Hex(secretKey, dataCheck));
  return params.toString();
}
