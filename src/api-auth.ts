import { timingSafeEqual } from 'node:crypto';
import type { FastifyInstance } from 'fastify';

export function requireApiSecret(fastify: FastifyInstance, configuredSecret: string | undefined): void {
  const apiSecret = configuredSecret?.length === 64 && /^[a-f0-9]+$/.test(configuredSecret)
    ? Buffer.from(configuredSecret)
    : undefined;

  fastify.addHook('onRequest', async (request, reply) => {
    reply.header('Cache-Control', 'private, no-store');
    if (!apiSecret) {
      return reply.code(503).send({ success: false, message: 'API authentication is unavailable.' });
    }

    const token = /^Bearer ([a-f0-9]{64})$/i.exec(request.headers.authorization ?? '')?.[1];
    if (!token || !timingSafeEqual(Buffer.from(token), apiSecret)) {
      return reply.header('WWW-Authenticate', 'Bearer').code(401).send({ success: false, message: 'Unauthorized.' });
    }
  });
}
