import { JwtService } from "@nestjs/jwt";
import type { Request } from "express";
import { PrismaService } from "../prisma/prisma.service";
import { config } from "../config";

const jwt = new JwtService({ secret: config.jwtSecret });
// Shared verification for route authentication and optional audit attribution.
// Never infer identity from a submitted username, email, or unverified JWT payload.
export async function sessionUser(request: Request, prisma: PrismaService) {
  const token: unknown = request.cookies?.[config.cookieName];
  if (typeof token !== "string" || !token) return null;
  let claims: { sub?: unknown; version?: unknown; exp?: unknown };
  try {
    claims = await jwt.verifyAsync(token, {
      algorithms: ["HS256"], issuer: "document-download", audience: "document-download-api",
    });
    if (typeof claims.sub !== "string" ||
      !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(claims.sub) ||
      !Number.isInteger(claims.version) || typeof claims.exp !== "number") return null;
  } catch { return null; }
  const user = await prisma.user.findUnique({
    where: { id: claims.sub as string },
    select: { id: true, username: true, email: true, createdAt: true, deletedAt: true, tokenVersion: true },
  });
  if (!user || user.deletedAt || user.tokenVersion !== claims.version) return null;
  return { id: user.id, username: user.username, email: user.email, createdAt: user.createdAt };
}
