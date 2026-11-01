import { createHash } from "node:crypto";
import { sessionUser } from "../auth/session-user";
import { Injectable, Logger, NotFoundException } from "@nestjs/common";
import type { ListAuditLogsDto, ListMyAuditLogsDto } from "./dto/audit.dto";
import type { Request } from "express";
import { Prisma, AuditAction } from "../generated/prisma/client";
import { PrismaService } from "../prisma/prisma.service";

export interface AuditMetadata {
  shareId?: string;
  publicLinkId?: string;
  recipientId?: string;
  audience?: "PLATFORM" | "USER" | "PUBLIC";
  permission?: string;
  previousPermission?: string;
  expiresAt?: string | null;
  previousExpiresAt?: string | null;
  maxDownloads?: number | null;
  previousMaxDownloads?: number | null;
  previousDownloadCount?: number;
  reason?: string;
  kind?: string;
  route?: string;
  method?: string;
  status?: number;
}
export interface AuditEntry {
  actorId?: string | null;
  documentId?: string | null;
  action: AuditAction;
  metadata?: AuditMetadata;
}

@Injectable()
export class AuditService {
  private readonly logger = new Logger(AuditService.name);
  constructor(private readonly prisma: PrismaService) {}

  listMine(actorId: string, query: ListMyAuditLogsDto) {
    return this.list({ actorId, documentId: query.documentId }, query, actorId);
  }

  async listDocument(ownerId: string, documentId: string, query: ListAuditLogsDto) {
    // Ownership is retained after soft deletion. Recipient access does not grant audit access.
    const document = await this.prisma.document.findFirst({
      where: { id: documentId, ownerId }, select: { id: true },
    });
    if (!document) throw new NotFoundException("Document not found");
    return this.list({ documentId, document: { ownerId } }, query, ownerId);
  }

  private async list(scope: Prisma.AuditLogWhereInput, query: ListAuditLogsDto, viewerId: string) {
    const { page, limit, action } = query;
    const rows = await this.prisma.auditLog.findMany({
      where: { ...scope, action: { equals: action, notIn: ["DOCUMENTS_LISTED", "OUTGOING_SHARES_LISTED"] } },
      orderBy: [{ createdAt: "desc" }, { id: "desc" }],
      skip: (page - 1) * limit, take: limit + 1,
      select: { id: true, actorId: true, documentId: true, action: true, metadata: true, createdAt: true,
        actor: { select: { username: true } },
        document: { select: { originalName: true, ownerId: true } },
      },
    });
    // Explicit allowlist prevents future metadata additions from exposing secrets.
    const keys = ["audience", "permission",
      "previousPermission", "expiresAt", "previousExpiresAt", "maxDownloads",
      "previousMaxDownloads", "previousDownloadCount", "reason", "kind", "route", "method", "status"];
    const pageRows = rows.slice(0, limit);
    const recipientId = (metadata: Prisma.JsonValue): string | null => {
      if (!metadata || typeof metadata !== "object" || Array.isArray(metadata)) return null;
      const id = metadata.recipientId;
      return typeof id === "string" && /^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/i.test(id) ? id : null;
    };
    const recipientIds = [...new Set(pageRows.map(row => recipientId(row.metadata)).filter((id): id is string => id !== null))];
    const recipients = recipientIds.length ? await this.prisma.user.findMany({
      where: { id: { in: recipientIds } }, select: { id: true, username: true },
    }) : [];
    const usernames = new Map(recipients.map(user => [user.id, user.username]));
    const items = pageRows.map(row => {
      const metadata = row.metadata && typeof row.metadata === "object" && !Array.isArray(row.metadata)
        ? Object.fromEntries(Object.entries(row.metadata).filter(([key]) => keys.includes(key)))
        : null;
      const recipient = recipientId(row.metadata);
      if (metadata && recipient) metadata.recipientUsername = usernames.get(recipient) ?? null;
      const documentExpected = row.documentId !== null ||
        /^(DOCUMENT_(?!LIST)|SHARE_|PUBLIC_LINK_)/.test(row.action) ||
        (row.action === "ACCESS_DENIED" && typeof metadata?.route === "string" &&
          (/^\/documents\/:/.test(metadata.route) || /^\/public-shares\//.test(metadata.route)));
      const hidden = row.action === "ACCESS_DENIED" && documentExpected && row.document?.ownerId !== viewerId;
      const documentStatus = hidden ? "HIDDEN" : row.document ? "AVAILABLE" : documentExpected ? "UNAVAILABLE" : "NOT_APPLICABLE";
      return {
        id: row.id,
        actorStatus: row.actor ? "IDENTIFIED" : "UNIDENTIFIED",
        documentStatus,
        actorUsername: row.actor?.username ?? null,
        // A guessed document ID in a denied request must not reveal its filename.
        documentTitle: hidden ? null : row.document?.originalName ?? null,
        action: row.action, metadata, createdAt: row.createdAt,
      };
    });
    // Reading audit history does not generate another success event.
    return { items, page, limit, hasNextPage: rows.length > limit };
  }

  // Intentionally no update or delete methods. Database triggers also reject those statements.
  record(entry: AuditEntry, tx: Prisma.TransactionClient = this.prisma) {
    return tx.auditLog.create({
      data: {
        ...entry,
        metadata: entry.metadata as Prisma.InputJsonObject | undefined,
      },
    });
  }

  recordMany(entries: AuditEntry[], tx: Prisma.TransactionClient) {
    return tx.auditLog.createMany({
      data: entries.map((entry) => ({
        ...entry,
        metadata: entry.metadata as Prisma.InputJsonObject | undefined,
      })),
    });
  }

  async denied(
    request: Request & { user?: { id: string } },
    status: number,
    route?: string,
  ) {
    try {
      const actorId = request.user?.id ?? (await sessionUser(request, this.prisma))?.id;
      const candidate: unknown =
        request.params?.documentId ?? request.params?.id;
      const id =
        typeof candidate === "string" &&
        /^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/i.test(
          candidate,
        )
          ? candidate
          : undefined;
      let document = id
        ? await this.prisma.document.findUnique({
            where: { id },
            select: { id: true },
          })
        : null;
      // Public endpoints carry the link token in the body, not a document route parameter.
      // Resolve a known link for audit association without storing or returning its token.
      if (!document && /^\/public-shares\/(resolve|download)$/.test(request.path)) {
        const token: unknown = request.body?.token;
        if (typeof token === "string" && /^[A-Za-z0-9_-]{43}$/.test(token)) {
          const link = await this.prisma.publicShareLink.findUnique({
            where: { tokenHash: createHash("sha256").update(token).digest("hex") },
            select: { documentId: true },
          });
          if (link) document = { id: link.documentId };
        }
      }
      const actor = actorId
        ? await this.prisma.user.findUnique({
            where: { id: actorId },
            select: { id: true },
          })
        : null;
      await this.record({
        actorId: actor?.id,
        documentId: document?.id,
        action: "ACCESS_DENIED",
        metadata: {
          route:
            route ??
            (typeof request.route?.path === "string"
              ? request.route.path
              : "/unmatched"),
          method: request.method,
          status,
        },
      });
    } catch {
      this.logger.error(
        "A denied request could not be audited; access remained denied",
      );
    }
  }
}
