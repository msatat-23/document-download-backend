import { Injectable } from "@nestjs/common";
import {
  createCipheriv,
  createDecipheriv,
  createHash,
  createHmac,
  randomBytes,
} from "node:crypto";
import { config } from "../config";
@Injectable()
export class PublicLinkUrlsService {
  private readonly key = createHmac("sha256", config.publicLinkEncryptionKey)
    .update("document-download/public-link-envelope/v1")
    .digest();
  encrypt(token: string, id: string) {
    const iv = randomBytes(12);
    const cipher = createCipheriv("aes-256-gcm", this.key, iv);
    cipher.setAAD(Buffer.from(id));
    const encrypted = Buffer.concat([
      cipher.update(token, "utf8"),
      cipher.final(),
    ]);
    return [
      "v1",
      iv.toString("base64url"),
      cipher.getAuthTag().toString("base64url"),
      encrypted.toString("base64url"),
    ].join(".");
  }
  url(link: {
    id: string;
    tokenCiphertext: string | null;
    tokenHash: string;
  }): string | null {
    if (!link.tokenCiphertext) return null;
    try {
      const [version, iv, tag, data, extra] = link.tokenCiphertext.split(".");
      if (version !== "v1" || !iv || !tag || !data || extra) return null;
      const decipher = createDecipheriv(
        "aes-256-gcm",
        this.key,
        Buffer.from(iv, "base64url"),
      );
      decipher.setAAD(Buffer.from(link.id));
      decipher.setAuthTag(Buffer.from(tag, "base64url"));
      const token = Buffer.concat([
        decipher.update(Buffer.from(data, "base64url")),
        decipher.final(),
      ]).toString("utf8");
      if (
        !/^[A-Za-z0-9_-]{43}$/.test(token) ||
        createHash("sha256").update(token).digest("hex") !== link.tokenHash
      )
        return null;
      return config.publicShareOrigin + "/share#" + token;
    } catch {
      return null;
    }
  }
}
