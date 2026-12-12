import type { Server } from 'node:http';
import type { ZkTeleAuthGateway } from './server.js';

/** Include partially received headers and idle sockets in the shutdown budget. */
export async function shutdownGateway(server: Server, gateway: ZkTeleAuthGateway, timeoutMs: number): Promise<boolean> {
  gateway.stopAccepting();
  let forced = false;
  const timer = setTimeout(() => {
    forced = true;
    server.closeAllConnections();
  }, timeoutMs);
  try {
    await new Promise<void>((resolve, reject) => {
      server.close(error => error ? reject(error) : resolve());
    });
    return !forced;
  } finally {
    clearTimeout(timer);
    await gateway.close();
  }
}
