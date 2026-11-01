import "dotenv/config";
import { resolve } from "node:path";

export function loadConfig(env: NodeJS.ProcessEnv) {
  const production = env.NODE_ENV === "production";
  const port = Number(env.PORT ?? 3000);
  if (!Number.isInteger(port) || port < 1 || port > 65535)
    throw new Error("PORT must be a valid port");
  const origin = (value: string, name: string) => {
    let parsed: URL;
    try {
      parsed = new URL(value);
    } catch {
      throw new Error(`${name} must be an absolute HTTP(S) origin`);
    }
    if (
      !["http:", "https:"].includes(parsed.protocol) ||
      parsed.username ||
      parsed.password ||
      parsed.pathname !== "/" ||
      parsed.search ||
      parsed.hash
    )
      throw new Error(`${name} must contain only an HTTP(S) origin`);
    if (production && parsed.protocol !== "https:")
      throw new Error(`${name} must use HTTPS in production`);
    return parsed.origin;
  };
  if (production && !env.APP_ORIGIN)
    throw new Error("APP_ORIGIN is required in production");
  const appOrigin = origin(
    env.APP_ORIGIN ?? `http://localhost:${port}`,
    "APP_ORIGIN",
  );
  const frontendOrigins = (env.FRONTEND_ORIGINS ?? "")
    .split(",")
    .map((x) => x.trim())
    .filter(Boolean)
    .map((x) => origin(x, "FRONTEND_ORIGINS"));
  const publicShareOrigin = origin(
    env.FRONTEND_URL ||
      frontendOrigins[0] ||
      (production ? appOrigin : "http://localhost:3001"),
    "FRONTEND_URL",
  );
  const publicLinkEncryptionKey =
    env.PUBLIC_LINK_ENCRYPTION_KEY || env.JWT_SECRET || "";
  if (Buffer.byteLength(publicLinkEncryptionKey) < 32)
    throw new Error(
      "PUBLIC_LINK_ENCRYPTION_KEY must contain at least 32 bytes",
    );
  const sameSite = env.COOKIE_SAME_SITE ?? "lax";
  if (sameSite !== "lax" && sameSite !== "strict" && sameSite !== "none")
    throw new Error("COOKIE_SAME_SITE must be lax, strict, or none");
  const secure = appOrigin.startsWith("https:");
  if (sameSite === "none" && !secure)
    throw new Error("SameSite=None requires an HTTPS APP_ORIGIN");
  const jwtSecret = env.JWT_SECRET ?? "";
  if (Buffer.byteLength(jwtSecret) < 32 || jwtSecret.startsWith("REPLACE_"))
    throw new Error("JWT_SECRET must contain at least 32 bytes");
  const swaggerUsername = env.SWAGGER_USERNAME ?? "";
  const swaggerPassword = env.SWAGGER_PASSWORD ?? "";
  if (!swaggerUsername || /[:\r\n]/.test(swaggerUsername))
    throw new Error(
      "SWAGGER_USERNAME is required and cannot contain colon or newlines",
    );
  if (swaggerPassword.length < 8 || swaggerPassword.startsWith("REPLACE_"))
    throw new Error("SWAGGER_PASSWORD must contain at least 8 characters");
  if (!env.DATABASE_URL) throw new Error("DATABASE_URL is required");
  const proxy = (env.TRUST_PROXY ?? "")
    .split(",")
    .map((x) => x.trim())
    .filter(Boolean);
  if (proxy.some((x) => /^(true|false|\d+|\*)$/.test(x)))
    throw new Error(
      "TRUST_PROXY must list trusted proxy IPs/subnets, not a boolean or hop count",
    );
  return {
    storagePath: resolve(env.STORAGE_PATH ?? "storage/documents"),
    production,
    port,
    appOrigin,
    publicShareOrigin,
    publicLinkEncryptionKey,
    allowedOrigins: [...new Set([appOrigin, ...frontendOrigins])],
    sameSite: sameSite as "lax" | "strict" | "none",
    secure,
    jwtSecret,
    swaggerUsername,
    swaggerPassword,
    cookieName: secure ? "__Host-access_token" : "access_token",
    tokenTtlSeconds: 30 * 24 * 60 * 60,
    trustProxy: proxy.length ? proxy : (false as const),
  };
}

export const config = loadConfig(process.env);
