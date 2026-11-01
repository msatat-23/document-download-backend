import { Injectable } from '@nestjs/common';
import { createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import type { Request, Response, CookieOptions } from 'express';
import { config } from '../config';

export const csrfCookieName = config.secure ? '__Host-csrf_session' : 'csrf_session';
const cookieOptions: CookieOptions = { httpOnly: true, secure: config.secure, sameSite: config.sameSite, path: '/' };
const lifetime = 15 * 60;
const seedPattern = /^[A-Za-z0-9_-]{43}$/;

@Injectable()
export class CsrfService {
  // Separate key domain from JWT signing; no additional secret or database storage required.
  private readonly key = createHmac('sha256', config.jwtSecret).update('document-download/csrf/key/v1').digest();

  rotate(response: Response) {
    const seed = randomBytes(32).toString('base64url');
    response.cookie(csrfCookieName, seed, { ...cookieOptions, maxAge: config.tokenTtlSeconds * 1000 });
    return seed;
  }

  clear(response: Response) { response.clearCookie(csrfCookieName, cookieOptions); }

  issue(request: Request, response: Response) {
    const existing: unknown = request.cookies?.[csrfCookieName];
    const seed = typeof existing === 'string' && seedPattern.test(existing) ? existing : this.rotate(response);
    const expiry = Math.floor(Date.now() / 1000) + lifetime;
    const payload = 'v1.' + expiry + '.' + randomBytes(32).toString('base64url');
    return { csrfToken: payload + '.' + this.mac(payload, seed, request).toString('base64url'), expiresAt: new Date(expiry * 1000).toISOString() };
  }

  verify(request: Request): boolean {
    const token = request.get('X-CSRF-Token');
    const seed: unknown = request.cookies?.[csrfCookieName];
    if (!token || token.length > 160 || typeof seed !== 'string' || !seedPattern.test(seed)) return false;
    const match = /^(v1\.(\d{10})\.[A-Za-z0-9_-]{43})\.([A-Za-z0-9_-]{43})$/.exec(token);
    if (!match) return false;
    const expiry = Number(match[2]);
    const now = Math.floor(Date.now() / 1000);
    if (expiry <= now || expiry > now + lifetime) return false;
    const supplied = Buffer.from(match[3], 'base64url');
    const expected = this.mac(match[1], seed, request);
    return supplied.length === expected.length && timingSafeEqual(supplied, expected);
  }

  private mac(payload: string, seed: string, request: Request) {
    const auth: unknown = request.cookies?.[config.cookieName];
    // Bind to the exact login session without putting the JWT into the readable token.
    const session = createHash('sha256').update(typeof auth === 'string' ? auth : '').digest('hex');
    return createHmac('sha256', this.key).update(JSON.stringify([payload, seed, session])).digest();
  }
}
