import { Injectable } from '@nestjs/common';
import { randomBytes, scrypt, timingSafeEqual } from 'node:crypto';

const parameters = {
  N: 65536,
  r: 8,
  p: 2,
  maxmem: 128 * 1024 * 1024,
};

function derive(password: string, salt: Buffer): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    scrypt(password, salt, 64, parameters, (error, key) =>
      error ? reject(error) : resolve(key),
    );
  });
}

@Injectable()
export class PasswordService {
  private dummyHashPromise?: Promise<string>;

  getDummyHash(): Promise<string> {
    this.dummyHashPromise ??= this.hash(
      randomBytes(32).toString('hex'),
    );

    return this.dummyHashPromise;
  }

  async hash(password: string): Promise<string> {
    const salt = randomBytes(16);
    const key = await derive(password, salt);

    return `scrypt$65536$8$2$${salt.toString('hex')}$${key.toString('hex')}`;
  }

  async verify(password: string, encoded: string): Promise<boolean> {
    if (!/^scrypt\$65536\$8\$2\$[a-f0-9]{32}\$[a-f0-9]{128}$/.test(encoded)) {
      return false;
    }

    const parts = encoded.split('$');
    const actual = await derive(password, Buffer.from(parts[4], 'hex'));

    return timingSafeEqual(actual, Buffer.from(parts[5], 'hex'));
  }
}