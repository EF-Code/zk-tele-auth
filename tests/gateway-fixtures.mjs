import { createHmac } from 'node:crypto';

export function signedInitData(botToken, authDate) {
  const params = new URLSearchParams({
    query_id: 'AAHdF6IQAAAAAN0XohDhrOrc',
    user: JSON.stringify({ id: 987654321, is_premium: false }),
    auth_date: String(authDate),
  });
  const dataCheck = [...params.entries()].sort(([a], [b]) => a.localeCompare(b)).map(([key, value]) => `${key}=${value}`).join('\n');
  const secretKey = createHmac('sha256', 'WebAppData').update(botToken).digest();
  params.set('hash', createHmac('sha256', secretKey).update(dataCheck).digest('hex'));
  return params.toString();
}
