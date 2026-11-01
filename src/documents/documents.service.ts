import {
  BadRequestException,
  ForbiddenException,
  Injectable,
  NotFoundException,
} from "@nestjs/common";
import { AuditService } from "../audit/audit.service";
import { lockDocument } from "../common/lock-document";
import type { FileHandle } from "node:fs/promises";
import { Prisma, Document } from "../generated/prisma/client";
import { PrismaService } from "../prisma/prisma.service";
import { ListDocumentsDto, UpdateDocumentDto } from "./dto/document.dto";
import { StorageService } from "./storage.service";

const responseFields = {
  id: true,
  ownerId: true,
  originalName: true,
  mimeType: true,
  sizeBytes: true,
  createdAt: true,
  updatedAt: true,
} as const;
function response(
  document: Document,
  access: "OWNER" | "READ" | "WRITE" = "OWNER",
) {
  const {
    id,
    ownerId,
    originalName,
    mimeType,
    sizeBytes,
    createdAt,
    updatedAt,
  } = document;
  return {
    id,
    ownerId,
    originalName,
    mimeType,
    sizeBytes,
    createdAt,
    updatedAt,
    access,
  };
}

@Injectable()
export class DocumentsService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly storage: StorageService,
    private readonly audit: AuditService,
  ) {}

  async upload(userId: string, file?: Express.Multer.File) {
    const prepared = await this.storage.prepare(file);
    const key = await this.storage.save(prepared);
    try {
      const document = await this.prisma.$transaction(async (tx) => {
        await tx.$queryRaw`SELECT id FROM users WHERE id = ${userId}::uuid FOR SHARE`;
        const user = await tx.user.findUnique({
          where: { id: userId },
          select: { deletedAt: true },
        });
        if (!user || user.deletedAt)
          throw new ForbiddenException("Account is unavailable");
        const created = await tx.document.create({
          data: {
            ownerId: userId,
            originalName: prepared.originalName,
            storageKey: key,
            mimeType: prepared.mimeType,
            sizeBytes: prepared.buffer.length,
          },
        });
        await this.audit.record(
          {
            actorId: userId,
            documentId: created.id,
            action: "DOCUMENT_UPLOADED",
          },
          tx,
        );
        return created;
      });
      return response(document);
    } catch (error) {
      await this.storage.discard(key);
      throw error;
    }
  }

  async list(userId: string, query: ListDocumentsDto) {
    const now = new Date();
    const items = await this.prisma.document.findMany({
      where: {
        deletedAt: null,
        owner: { deletedAt: null },
        OR: [
          { ownerId: userId },
          {
            documentShares: {
              some: {
                userId,
                revokedAt: null,
                OR: [{ expiresAt: null }, { expiresAt: { gt: now } }],
              },
            },
          },
        ],
      },
      select: {
        ...responseFields,
        documentShares: {
          where: {
            userId,
            revokedAt: null,
            OR: [{ expiresAt: null }, { expiresAt: { gt: now } }],
          },
          select: { permission: true },
        },
      },
      orderBy: [{ createdAt: "desc" }, { id: "desc" }],
      skip: (query.page - 1) * query.limit,
      take: query.limit,
    });
    return {
      items: items.map(({ documentShares, ...item }) => ({
        ...item,
        access:
          item.ownerId === userId
            ? "OWNER"
            : (documentShares[0]?.permission ?? "READ"),
      })),
      page: query.page,
      limit: query.limit,
    };
  }

  async get(userId: string, id: string) {
    return this.prisma.$transaction(async (tx) => {
      const { document, share } = await this.authorize(tx, userId, id, "read");
      await this.audit.record(
        {
          actorId: userId,
          documentId: id,
          action: "DOCUMENT_READ",
          metadata: { kind: "metadata" },
        },
        tx,
      );
      return response(document, share?.permission);
    });
  }

  async update(
    userId: string,
    id: string,
    dto: UpdateDocumentDto,
    file?: Express.Multer.File,
  ) {
    if (!file && dto.originalName === undefined)
      throw new BadRequestException("Provide a file or originalName");
    const prepared = file ? await this.storage.prepare(file) : undefined;
    const key = prepared ? await this.storage.save(prepared) : undefined;
    let oldKey: string | undefined;
    let document: Document;
    try {
      document = await this.prisma.$transaction(async (tx) => {
        const { document: current } = await this.authorize(
          tx,
          userId,
          id,
          "write",
          true,
        );
        const updated = await tx.document.update({
          where: { id },
          data: {
            originalName:
              dto.originalName ??
              prepared?.originalName ??
              current.originalName,
            ...(prepared && key
              ? {
                  storageKey: key,
                  mimeType: prepared.mimeType,
                  sizeBytes: prepared.buffer.length,
                }
              : {}),
          },
        });
        await this.audit.record(
          { actorId: userId, documentId: id, action: "DOCUMENT_UPDATED" },
          tx,
        );
        if (key) oldKey = current.storageKey;
        return updated;
      });
    } catch (error) {
      if (key) await this.storage.discard(key);
      throw error;
    }
    // Downloads open their own file handle before releasing the document lock.
    // Unlinking an old immutable file does not change an already-open stream.
    if (oldKey) await this.storage.discard(oldKey);
    return response(document, document.ownerId === userId ? "OWNER" : "WRITE");
  }

  async softDelete(userId: string, id: string) {
    await this.prisma.$transaction(async (tx) => {
      await this.authorize(tx, userId, id, "owner", true);
      const [{ now }] = await tx.$queryRaw<
        Array<{ now: Date }>
      >`SELECT clock_timestamp() AS now`;
      const activeShares = await tx.documentShare.findMany({
        where: {
          documentId: id,
          revokedAt: null,
          OR: [{ expiresAt: null }, { expiresAt: { gt: now } }],
        },
        select: { id: true },
      });
      if (activeShares.length) {
        await tx.documentShare.updateMany({
          where: { id: { in: activeShares.map((share) => share.id) } },
          data: { revokedAt: now },
        });
        await this.audit.recordMany(
          activeShares.map((share) => ({
            actorId: userId,
            documentId: id,
            action: "SHARE_REVOKED" as const,
            metadata: { shareId: share.id, reason: "document_deleted" },
          })),
          tx,
        );
      }
      const publicLinks = await tx.publicShareLink.findMany({
        where: { documentId: id, revokedAt: null },
        select: { id: true },
      });
      if (publicLinks.length) {
        await tx.publicShareLink.updateMany({
          where: { id: { in: publicLinks.map((link) => link.id) } },
          data: { revokedAt: now },
        });
        await this.audit.recordMany(
          publicLinks.map((link) => ({
            actorId: userId,
            documentId: id,
            action: "PUBLIC_LINK_REVOKED" as const,
            metadata: { publicLinkId: link.id, reason: "document_deleted" },
          })),
          tx,
        );
      }
      await tx.document.update({ where: { id }, data: { deletedAt: now } });
      await this.audit.record(
        { actorId: userId, documentId: id, action: "DOCUMENT_DELETED" },
        tx,
      );
    });
  }

  async openFile(
    userId: string,
    id: string,
    inline: boolean,
    headOnly = false,
  ) {
    let handle: FileHandle | undefined;
    try {
      const document = await this.prisma.$transaction(async (tx) => {
        const { document, share } = await this.authorize(
          tx,
          userId,
          id,
          "read",
          true,
        );
        handle = await this.storage.open(document.storageKey);
        const stat = await handle.stat();
        if (!stat.isFile() || stat.size !== document.sizeBytes)
          throw new NotFoundException("Document file is unavailable");
        if (!headOnly) {
          if (share) {
            // Conditional UPDATE prevents the final download slot from being claimed twice.
            const claimed = await tx.$executeRaw`
              UPDATE document_shares SET download_count = download_count + 1, updated_at = clock_timestamp()
              WHERE id = ${share.id}::uuid AND revoked_at IS NULL
                AND (expires_at IS NULL OR expires_at > clock_timestamp())
                AND (max_downloads IS NULL OR download_count < max_downloads)`;
            if (claimed !== 1)
              throw new ForbiddenException(
                "Share expired, revoked, or download limit reached",
              );
          }
          await this.audit.record(
            {
              actorId: userId,
              documentId: id,
              action: inline ? "DOCUMENT_READ" : "DOCUMENT_DOWNLOADED",
              metadata: { kind: inline ? "content" : "download" },
            },
            tx,
          );
        }
        return document;
      });
      if (headOnly) {
        await handle!.close();
        return { document: response(document), stream: undefined };
      }
      return {
        document: response(document),
        stream: handle!.createReadStream(),
      };
    } catch (error) {
      await handle?.close().catch(() => undefined);
      throw error;
    }
  }

  private async authorize(
    tx: Prisma.TransactionClient,
    userId: string,
    id: string,
    mode: "read" | "write" | "owner",
    lock = false,
  ) {
    // Transfers, updates, soft deletion, and share mutations use the same document lock.
    if (lock) await lockDocument(tx, id, [userId]);
    const document = await tx.document.findUnique({
      where: { id },
      include: {
        owner: { select: { deletedAt: true } },
        documentShares: { where: { userId } },
      },
    });
    const user = await tx.user.findUnique({
      where: { id: userId },
      select: { deletedAt: true },
    });
    if (
      !document ||
      document.deletedAt ||
      document.owner.deletedAt ||
      !user ||
      user.deletedAt
    )
      throw new NotFoundException("Document not found");
    if (document.ownerId === userId) return { document, share: undefined };
    const share = document.documentShares[0];
    const [{ now }] = await tx.$queryRaw<
      Array<{ now: Date }>
    >`SELECT clock_timestamp() AS now`;
    if (
      mode === "owner" ||
      !share ||
      share.revokedAt ||
      (share.expiresAt && share.expiresAt <= now) ||
      (mode === "write" && share.permission !== "WRITE")
    )
      throw new NotFoundException("Document not found");
    return { document, share };
  }
}
