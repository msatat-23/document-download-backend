import { remainingDownloads } from "../common/share-details";
import { PublicLinkUrlsService } from "../public-links/public-link-urls.service";
import {
  BadRequestException,
  ConflictException,
  Injectable,
  NotFoundException,
} from "@nestjs/common";
import { AuditService } from "../audit/audit.service";
import { lockDocument } from "../common/lock-document";
import { DocumentShare, Prisma } from "../generated/prisma/client";
import { PrismaService } from "../prisma/prisma.service";
import {
  CreateShareDto,
  ListSharesDto,
  ListOutgoingSharesDto,
  UpdateShareDto,
} from "./dto/share.dto";
const recipient = { select: { id: true, username: true } } as const;
@Injectable()
export class SharesService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditService,
    private readonly urls: PublicLinkUrlsService,
  ) {}
  async create(actorId: string, documentId: string, dto: CreateShareDto) {
    if (dto.userIds.includes(actorId))
      throw new BadRequestException("You already own this document");
    try {
      return await this.prisma.$transaction(async (tx) => {
        await lockDocument(tx, documentId, [actorId, ...dto.userIds]);
        await this.owner(tx, actorId, documentId);
        const recipients = await tx.user.count({
          where: { id: { in: dto.userIds }, deletedAt: null },
        });
        if (recipients !== dto.userIds.length)
          throw new BadRequestException(
            "One or more selected users are unavailable",
          );
        const now = await this.now(tx);
        const expiresAt = this.expiry(dto.expiresAt, now);
        const items = [];
        for (const userId of [...dto.userIds].sort()) {
          const current = await tx.documentShare.findUnique({
            where: { documentId_userId: { documentId, userId } },
          });
          if (current && this.active(current, now))
            throw new ConflictException(
              "An active share already exists for a selected user",
            );
          const data = {
            permission: dto.permission,
            expiresAt,
            maxDownloads: dto.maxDownloads ?? null,
            revokedAt: null,
            downloadCount: 0,
          };
          const share = current
            ? await tx.documentShare.update({
                where: { id: current.id },
                data,
                include: { recipient },
              })
            : await tx.documentShare.create({
                data: { documentId, userId, ...data },
                include: { recipient },
              });
          await this.audit.record(
            {
              actorId,
              documentId,
              action: current ? "SHARE_RENEWED" : "SHARE_CREATED",
              metadata: {
                shareId: share.id,
                recipientId: userId,
                audience: "USER",
                permission: share.permission,
                expiresAt: share.expiresAt?.toISOString() ?? null,
                maxDownloads: share.maxDownloads,
                ...(current
                  ? {
                      previousPermission: current.permission,
                      previousDownloadCount: current.downloadCount,
                    }
                  : {}),
              },
            },
            tx,
          );
          items.push({
            ...share,
            remainingDownloads: remainingDownloads(share),
          });
        }
        return { items };
      });
    } catch (error) {
      if (
        error instanceof Prisma.PrismaClientKnownRequestError &&
        error.code === "P2002"
      )
        throw new ConflictException(
          "An active share already exists for a selected user",
        );
      throw error;
    }
  }
  async list(actorId: string, documentId: string, query: ListSharesDto) {
    return this.prisma.$transaction(async (tx) => {
      await this.owner(tx, actorId, documentId);
      const items = await tx.documentShare.findMany({
        where: { documentId, userId: { not: null } },
        include: { recipient },
        orderBy: [{ createdAt: "desc" }, { id: "desc" }],
        skip: (query.page - 1) * query.limit,
        take: query.limit,
      });
      await this.audit.record(
        { actorId, documentId, action: "SHARES_LISTED" },
        tx,
      );
      return {
        items: items.map((share) => ({
          ...share,
          remainingDownloads: remainingDownloads(share),
        })),
        page: query.page,
        limit: query.limit,
      };
    });
  }

  async listOutgoing(actorId: string, query: ListOutgoingSharesDto) {
    return this.prisma.$transaction(
      async (tx) => {
        const now = await this.now(tx);
        const active = {
          revokedAt: null,
          OR: [{ expiresAt: null }, { expiresAt: { gt: now } }],
        };
        const recipients: Prisma.DocumentShareWhereInput = {
          userId: { not: null },
          ...(query.status === "active"
            ? { ...active, recipient: { is: { deletedAt: null } } }
            : {}),
        };
        const publicLinks: Prisma.PublicShareLinkWhereInput =
          query.status === "active" ? active : {};
        const audiences: Prisma.DocumentWhereInput[] = [];
        if (query.audience !== "public")
          audiences.push({ documentShares: { some: recipients } });
        if (query.audience !== "people")
          audiences.push({ publicLinks: { some: publicLinks } });
        const where: Prisma.DocumentWhereInput = {
          ownerId: actorId,
          deletedAt: null,
          owner: { deletedAt: null },
          OR: audiences,
        };
        const total = await tx.document.count({ where });
        const documents = await tx.document.findMany({
          where,
          orderBy: [{ createdAt: "desc" }, { id: "desc" }],
          skip: (query.page - 1) * query.limit,
          take: query.limit,
          select: {
            id: true,
            ownerId: true,
            originalName: true,
            mimeType: true,
            sizeBytes: true,
            createdAt: true,
            updatedAt: true,
            documentShares: {
              where: recipients,
              take: 10,
              orderBy: [{ createdAt: "desc" }, { id: "desc" }],
              include: {
                recipient: {
                  select: { id: true, username: true, deletedAt: true },
                },
              },
            },
            publicLinks: {
              where: publicLinks,
              take: 10,
              orderBy: [{ createdAt: "desc" }, { id: "desc" }],
              select: {
                id: true,
                tokenCiphertext: true,
                tokenHash: true,
                expiresAt: true,
                revokedAt: true,
                maxDownloads: true,
                downloadCount: true,
                createdAt: true,
                updatedAt: true,
                // Expose only this boolean at the SQL boundary, never a password hash.
              },
            },
            _count: {
              select: {
                documentShares: { where: recipients },
                publicLinks: { where: publicLinks },
              },
            },
          },
        });
        // Password protection is derived inside PostgreSQL; password hashes are never loaded into this response graph.
        const ids = documents.flatMap((document) =>
          document.publicLinks.map((link) => link.id),
        );
        const flags = ids.length
          ? await tx.$queryRaw<
              Array<{ id: string; passwordProtected: boolean }>
            >`
        SELECT id, (password_hash IS NOT NULL) AS "passwordProtected" FROM public_share_links WHERE id IN (${Prisma.join(ids.map((id) => Prisma.sql`${id}::uuid`))})`
          : [];
        const protectedById = new Map(
          flags.map((flag) => [flag.id, flag.passwordProtected]),
        );
        const state = (value: {
          revokedAt: Date | null;
          expiresAt: Date | null;
        }) =>
          value.revokedAt
            ? "REVOKED"
            : value.expiresAt && value.expiresAt <= now
              ? "EXPIRED"
              : "ACTIVE";
        const items = documents.map(
          ({ documentShares, publicLinks, _count, ...document }) => ({
            ...document,
            access: "OWNER" as const,
            recipients: {
              items: documentShares.map(({ recipient, ...share }) => ({
                ...share,
                remainingDownloads: remainingDownloads(share),
                recipient: { id: recipient!.id, username: recipient!.username },
                state: recipient!.deletedAt
                  ? "RECIPIENT_UNAVAILABLE"
                  : state(share),
              })),
              total: _count.documentShares,
              hasMore: _count.documentShares > documentShares.length,
            },
            publicLinks: {
              items: publicLinks.map(
                ({ tokenCiphertext, tokenHash, ...link }) => ({
                  ...link,
                  url: this.urls.url({
                    id: link.id,
                    tokenCiphertext,
                    tokenHash,
                  }),
                  remainingDownloads: remainingDownloads(link),
                  passwordProtected: protectedById.get(link.id) ?? false,
                  state: state(link),
                }),
              ),
              total: _count.publicLinks,
              hasMore: _count.publicLinks > publicLinks.length,
            },
          }),
        );
        return {
          items,
          page: query.page,
          limit: query.limit,
          total,
          totalPages: Math.ceil(total / query.limit),
          hasNextPage: query.page * query.limit < total,
          asOf: now,
        };
      },
      { isolationLevel: Prisma.TransactionIsolationLevel.RepeatableRead },
    );
  }
  async update(
    actorId: string,
    documentId: string,
    shareId: string,
    dto: UpdateShareDto,
  ) {
    if (
      dto.permission === undefined &&
      dto.expiresAt === undefined &&
      dto.maxDownloads === undefined
    )
      throw new BadRequestException(
        "Provide permission, expiresAt or maxDownloads",
      );
    return this.prisma.$transaction(async (tx) => {
      await lockDocument(tx, documentId, [actorId]);
      await this.owner(tx, actorId, documentId);
      const current = await tx.documentShare.findFirst({
        where: { id: shareId, documentId, userId: { not: null } },
      });
      if (!current) throw new NotFoundException("Share not found");
      const now = await this.now(tx);
      if (!this.active(current, now))
        throw new ConflictException(
          "Share is expired or revoked; create it again to renew",
        );
      const share = await tx.documentShare.update({
        where: { id: shareId },
        data: {
          permission: dto.permission,
          expiresAt:
            dto.expiresAt === undefined
              ? undefined
              : this.expiry(dto.expiresAt, now),
          maxDownloads: dto.maxDownloads,
        },
        include: { recipient },
      });
      await this.audit.record(
        {
          actorId,
          documentId,
          action: "SHARE_UPDATED",
          metadata: {
            shareId,
            recipientId: current.userId!,
            audience: "USER",
            permission: share.permission,
            previousPermission: current.permission,
            expiresAt: share.expiresAt?.toISOString() ?? null,
            previousExpiresAt: current.expiresAt?.toISOString() ?? null,
            maxDownloads: share.maxDownloads,
            previousMaxDownloads: current.maxDownloads,
          },
        },
        tx,
      );
      return { ...share, remainingDownloads: remainingDownloads(share) };
    });
  }
  async revoke(actorId: string, documentId: string, shareId: string) {
    await this.prisma.$transaction(async (tx) => {
      await lockDocument(tx, documentId, [actorId]);
      await this.owner(tx, actorId, documentId);
      const share = await tx.documentShare.findFirst({
        where: { id: shareId, documentId, userId: { not: null } },
      });
      if (!share) throw new NotFoundException("Share not found");
      if (share.revokedAt) return;
      await tx.documentShare.update({
        where: { id: shareId },
        data: { revokedAt: await this.now(tx) },
      });
      await this.audit.record(
        {
          actorId,
          documentId,
          action: "SHARE_REVOKED",
          metadata: { shareId, recipientId: share.userId!, audience: "USER" },
        },
        tx,
      );
    });
  }
  private async owner(
    tx: Prisma.TransactionClient,
    actorId: string,
    documentId: string,
  ) {
    const document = await tx.document.findFirst({
      where: {
        id: documentId,
        ownerId: actorId,
        deletedAt: null,
        owner: { deletedAt: null },
      },
      select: { id: true },
    });
    if (!document) throw new NotFoundException("Document not found");
  }
  private active(share: DocumentShare, now: Date) {
    return !share.revokedAt && (!share.expiresAt || share.expiresAt > now);
  }
  private async now(tx: Prisma.TransactionClient) {
    return (
      await tx.$queryRaw<Array<{ now: Date }>>`SELECT clock_timestamp() AS now`
    )[0].now;
  }
  private expiry(value: string | null | undefined, now: Date) {
    if (value == null) return null;
    const date = new Date(value);
    if (!Number.isFinite(date.getTime()) || date <= now)
      throw new BadRequestException("expiresAt must be in the future");
    return date;
  }
}
