import { PublicLinkUrlsService } from "./public-link-urls.service";
import { remainingDownloads } from "../common/share-details";
import {
  BadRequestException,
  ConflictException,
  ForbiddenException,
  Injectable,
  NotFoundException,
  UnauthorizedException,
} from "@nestjs/common";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import type { FileHandle } from "node:fs/promises";
import { PrismaService } from "../prisma/prisma.service";
import { Prisma, PublicShareLink } from "../generated/prisma/client";
import { AuditService } from "../audit/audit.service";
import { PasswordService } from "../auth/password.service";
import { StorageService } from "../documents/storage.service";
import { lockDocument } from "../common/lock-document";
import { ListSharesDto } from "../shares/dto/share.dto";
import {
  CreatePublicLinkDto,
  UpdatePublicLinkDto,
  UsePublicLinkDto,
} from "./dto/public-link.dto";
const documentFields = {
  id: true,
  originalName: true,
  mimeType: true,
  sizeBytes: true,
} as const;
function safe(link: PublicShareLink, urls: PublicLinkUrlsService) {
  return {
    id: link.id,
    url: urls.url(link),
    remainingDownloads: remainingDownloads(link),
    documentId: link.documentId,
    expiresAt: link.expiresAt,
    revokedAt: link.revokedAt,
    maxDownloads: link.maxDownloads,
    downloadCount: link.downloadCount,
    passwordProtected: link.passwordHash !== null,
    createdAt: link.createdAt,
    updatedAt: link.updatedAt,
  };
}
@Injectable()
export class PublicLinksService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditService,
    private readonly passwords: PasswordService,
    private readonly storage: StorageService,
    private readonly urls: PublicLinkUrlsService,
  ) {}
  async create(actorId: string, documentId: string, dto: CreatePublicLinkDto) {
    const token = randomBytes(32).toString("base64url");
    const id = randomUUID();
    const passwordHash = dto.password
      ? await this.passwords.hash(dto.password)
      : null;
    const link = await this.prisma.$transaction(async (tx) => {
      await lockDocument(tx, documentId, [actorId]);
      await this.owner(tx, actorId, documentId);
      const now = await this.now(tx);
      const created = await tx.publicShareLink.create({
        data: {
          id,
          documentId,
          tokenHash: this.hash(token),
          tokenCiphertext: this.urls.encrypt(token, id),
          passwordHash,
          expiresAt: this.expiry(dto.expiresAt, now),
          maxDownloads: dto.maxDownloads ?? null,
        },
      });
      await this.audit.record(
        {
          actorId,
          documentId,
          action: "PUBLIC_LINK_CREATED",
          metadata: {
            publicLinkId: created.id,
            audience: "PUBLIC",
            expiresAt: created.expiresAt?.toISOString() ?? null,
            maxDownloads: created.maxDownloads,
          },
        },
        tx,
      );
      return created;
    });
    // Owner lists can recover the URL from its encrypted envelope; audits never contain tokens.
    return { ...safe(link, this.urls), token };
  }
  async list(actorId: string, documentId: string, query: ListSharesDto) {
    return this.prisma.$transaction(async (tx) => {
      await this.owner(tx, actorId, documentId);
      const links = await tx.publicShareLink.findMany({
        where: { documentId },
        orderBy: [{ createdAt: "desc" }, { id: "desc" }],
        take: query.limit,
        skip: (query.page - 1) * query.limit,
      });
      await this.audit.record(
        {
          actorId,
          documentId,
          action: "SHARES_LISTED",
          metadata: { audience: "PUBLIC" },
        },
        tx,
      );
      return {
        items: links.map((link) => safe(link, this.urls)),
        page: query.page,
        limit: query.limit,
      };
    });
  }
  async update(
    actorId: string,
    documentId: string,
    id: string,
    dto: UpdatePublicLinkDto,
  ) {
    if (
      dto.expiresAt === undefined &&
      dto.maxDownloads === undefined &&
      dto.password === undefined
    )
      throw new BadRequestException(
        "Provide expiresAt, maxDownloads or password",
      );
    const passwordHash =
      dto.password === undefined
        ? undefined
        : dto.password === null
          ? null
          : await this.passwords.hash(dto.password);
    return this.prisma.$transaction(async (tx) => {
      await lockDocument(tx, documentId, [actorId]);
      await this.owner(tx, actorId, documentId);
      const current = await tx.publicShareLink.findFirst({
        where: { id, documentId },
      });
      if (!current) throw new NotFoundException("Public link not found");
      const now = await this.now(tx);
      if (current.revokedAt || (current.expiresAt && current.expiresAt <= now))
        throw new ConflictException(
          "This link is expired or revoked. Create a new link.",
        );
      const link = await tx.publicShareLink.update({
        where: { id },
        data: {
          expiresAt:
            dto.expiresAt === undefined
              ? undefined
              : this.expiry(dto.expiresAt, now),
          maxDownloads: dto.maxDownloads,
          passwordHash,
        },
      });
      await this.audit.record(
        {
          actorId,
          documentId,
          action: "PUBLIC_LINK_UPDATED",
          metadata: {
            publicLinkId: id,
            audience: "PUBLIC",
            expiresAt: link.expiresAt?.toISOString() ?? null,
            maxDownloads: link.maxDownloads,
          },
        },
        tx,
      );
      return safe(link, this.urls);
    });
  }
  async regenerate(actorId: string, documentId: string, id: string) {
    const token = randomBytes(32).toString("base64url");
    return this.prisma.$transaction(async (tx) => {
      await lockDocument(tx, documentId, [actorId]);
      await this.owner(tx, actorId, documentId);
      const current = await tx.publicShareLink.findFirst({
        where: { id, documentId },
      });
      if (!current) throw new NotFoundException("Public link not found");
      const now = await this.now(tx);
      if (current.revokedAt || (current.expiresAt && current.expiresAt <= now))
        throw new ConflictException(
          "Create a new link for expired or revoked sharing.",
        );
      const link = await tx.publicShareLink.update({
        where: { id },
        data: {
          tokenHash: this.hash(token),
          tokenCiphertext: this.urls.encrypt(token, id),
        },
      });
      await this.audit.record(
        {
          actorId,
          documentId,
          action: "PUBLIC_LINK_UPDATED",
          metadata: {
            publicLinkId: id,
            audience: "PUBLIC",
            reason: "url_regenerated",
          },
        },
        tx,
      );
      return { ...safe(link, this.urls), token };
    });
  }
  async revoke(actorId: string, documentId: string, id: string) {
    await this.prisma.$transaction(async (tx) => {
      await lockDocument(tx, documentId, [actorId]);
      await this.owner(tx, actorId, documentId);
      const current = await tx.publicShareLink.findFirst({
        where: { id, documentId },
      });
      if (!current) throw new NotFoundException("Public link not found");
      if (current.revokedAt) return;
      await tx.publicShareLink.update({
        where: { id },
        data: { revokedAt: await this.now(tx) },
      });
      await this.audit.record(
        {
          actorId,
          documentId,
          action: "PUBLIC_LINK_REVOKED",
          metadata: { publicLinkId: id, audience: "PUBLIC" },
        },
        tx,
      );
    });
  }
  async resolve(dto: UsePublicLinkDto, actorId?: string) {
    const candidate = await this.checkPassword(dto);
    return this.prisma.$transaction(async (tx) => {
      await lockDocument(tx, candidate.documentId, []);
      const link = await this.admit(tx, candidate);
      const document = await tx.document.findUniqueOrThrow({
        where: { id: link.documentId },
        select: documentFields,
      });
      await this.audit.record(
        {
          actorId,
          documentId: link.documentId,
          action: "PUBLIC_LINK_ACCESSED",
          metadata: {
            publicLinkId: link.id,
            audience: "PUBLIC",
            kind: "metadata",
          },
        },
        tx,
      );
      return {
        document,
        expiresAt: link.expiresAt,
        maxDownloads: link.maxDownloads,
        downloadCount: link.downloadCount,
      };
    });
  }
  async download(dto: UsePublicLinkDto, actorId?: string) {
    const candidate = await this.checkPassword(dto);
    let handle: FileHandle | undefined;
    try {
      const document = await this.prisma.$transaction(async (tx) => {
        await lockDocument(tx, candidate.documentId, []);
        const link = await this.admit(tx, candidate);
        const document = await tx.document.findUniqueOrThrow({
          where: { id: link.documentId },
        });
        handle = await this.storage.open(document.storageKey);
        const stat = await handle.stat();
        if (!stat.isFile() || stat.size !== document.sizeBytes)
          throw new NotFoundException("Document file is unavailable");
        const claimed = await tx.$executeRaw`
          UPDATE public_share_links SET download_count = download_count + 1, updated_at = clock_timestamp()
          WHERE id = ${link.id}::uuid AND revoked_at IS NULL
            AND (expires_at IS NULL OR expires_at > clock_timestamp())
            AND (max_downloads IS NULL OR download_count < max_downloads)`;
        if (claimed !== 1)
          throw new ForbiddenException({
            statusCode: 403,
            code: "PUBLIC_LINK_UNAVAILABLE",
            message:
              "This link has expired or its download limit has been reached.",
          });
        await this.audit.record(
          {
            actorId,
            documentId: link.documentId,
            action: "PUBLIC_LINK_DOWNLOADED",
            metadata: {
              publicLinkId: link.id,
              audience: "PUBLIC",
              kind: "download",
            },
          },
          tx,
        );
        return {
          id: document.id,
          originalName: document.originalName,
          mimeType: document.mimeType,
          sizeBytes: document.sizeBytes,
        };
      });
      return { document, stream: handle!.createReadStream() };
    } catch (error) {
      await handle?.close().catch(() => undefined);
      throw error;
    }
  }
  private async checkPassword(dto: UsePublicLinkDto) {
    const candidate = await this.prisma.publicShareLink.findUnique({
      where: { tokenHash: this.hash(dto.token) },
      include: {
        document: { include: { owner: { select: { deletedAt: true } } } },
      },
    });
    if (
      !candidate ||
      candidate.revokedAt ||
      (candidate.expiresAt && candidate.expiresAt <= new Date()) ||
      candidate.document.deletedAt ||
      candidate.document.owner.deletedAt
    )
      throw this.unavailable();
    if (candidate.passwordHash) {
      if (dto.password === undefined)
        throw new UnauthorizedException({
          statusCode: 401,
          code: "PUBLIC_PASSWORD_REQUIRED",
          message: "Enter the password to open this link.",
        });
      if (!(await this.passwords.verify(dto.password, candidate.passwordHash)))
        throw new UnauthorizedException({
          statusCode: 401,
          code: "PUBLIC_PASSWORD_INVALID",
          message: "That password is incorrect. Please try again.",
        });
    }
    return candidate;
  }
  private async admit(
    tx: Prisma.TransactionClient,
    candidate: PublicShareLink,
  ) {
    const link = await tx.publicShareLink.findUnique({
      where: { id: candidate.id },
      include: {
        document: { include: { owner: { select: { deletedAt: true } } } },
      },
    });
    const now = await this.now(tx);
    if (
      !link ||
      link.revokedAt ||
      (link.expiresAt && link.expiresAt <= now) ||
      link.document.deletedAt ||
      link.document.owner.deletedAt
    )
      throw this.unavailable();
    // Password hashing occurs before locking. Recheck its version under the document lock.
    if (link.tokenHash !== candidate.tokenHash) throw this.unavailable();
    if (link.passwordHash !== candidate.passwordHash)
      throw new UnauthorizedException({
        statusCode: 401,
        code: "PUBLIC_PASSWORD_REQUIRED",
        message: "The link password changed. Please enter it again.",
      });
    return link;
  }
  private hash(token: string) {
    return createHash("sha256").update(token).digest("hex");
  }
  private unavailable() {
    return new NotFoundException("This link is unavailable or has expired.");
  }
  private async owner(
    tx: Prisma.TransactionClient,
    actorId: string,
    documentId: string,
  ) {
    if (
      !(await tx.document.findFirst({
        where: {
          id: documentId,
          ownerId: actorId,
          deletedAt: null,
          owner: { deletedAt: null },
        },
        select: { id: true },
      }))
    )
      throw new NotFoundException("Document not found");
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
