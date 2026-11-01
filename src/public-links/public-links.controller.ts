import {
  Body,
  Controller,
  Delete,
  Get,
  HttpCode,
  Logger,
  Param,
  ParseUUIDPipe,
  Patch,
  Post,
  Query,
  Req,
  Res,
  StreamableFile,
} from "@nestjs/common";
import {
  ApiCookieAuth,
  ApiCreatedResponse,
  ApiHeader,
  ApiNoContentResponse,
  ApiOkResponse,
  ApiOperation,
  ApiTags,
} from "@nestjs/swagger";
import { Throttle } from "@nestjs/throttler";
import type { Response } from "express";
import { create as contentDisposition } from "content-disposition";
import type { AuthRequest } from "../auth/auth-request";
import { Public } from "../auth/public.decorator";
import { ListSharesDto } from "../shares/dto/share.dto";
import {
  CreatePublicLinkDto,
  UpdatePublicLinkDto,
  UsePublicLinkDto,
} from "./dto/public-link.dto";
import { PublicLinksService } from "./public-links.service";
@ApiTags("Public link management")
@ApiCookieAuth("cookieAuth")
@Controller("documents/:documentId/public-links")
export class PublicLinksController {
  constructor(private readonly links: PublicLinksService) {}
  @Post()
  @Throttle({ default: { limit: 20, ttl: 60000 } })
  @ApiHeader({ name: "X-CSRF-Token", required: true })
  @ApiOperation({
    summary:
      "Owner creates a public, read-only download link; URL is retrievable by its owner",
  })
  @ApiCreatedResponse({
    description:
      "Safe link settings plus token; never passwordHash or tokenHash",
  })
  create(
    @Req() request: AuthRequest,
    @Param("documentId", ParseUUIDPipe) documentId: string,
    @Body() dto: CreatePublicLinkDto,
  ) {
    return this.links.create(request.user.id, documentId, dto);
  }
  @Get()
  @ApiOperation({
    summary: "Owner lists public link settings; including the retrievable URL",
  })
  list(
    @Req() request: AuthRequest,
    @Param("documentId", ParseUUIDPipe) documentId: string,
    @Query() query: ListSharesDto,
  ) {
    return this.links.list(request.user.id, documentId, query);
  }
  @Patch(":linkId")
  @Throttle({ default: { limit: 20, ttl: 60000 } })
  @ApiHeader({ name: "X-CSRF-Token", required: true })
  @ApiOperation({
    summary:
      "Owner updates an active link; usage is preserved; password null removes protection",
  })
  update(
    @Req() request: AuthRequest,
    @Param("documentId", ParseUUIDPipe) documentId: string,
    @Param("linkId", ParseUUIDPipe) linkId: string,
    @Body() dto: UpdatePublicLinkDto,
  ) {
    return this.links.update(request.user.id, documentId, linkId, dto);
  }
  @Post(":linkId/regenerate")
  @Throttle({ default: { limit: 10, ttl: 60000 } })
  @ApiHeader({ name: "X-CSRF-Token", required: true })
  @ApiOperation({
    summary:
      "Owner explicitly replaces a public URL; prior URL stops working; limits, password and usage remain unchanged",
  })
  regenerate(
    @Req() request: AuthRequest,
    @Param("documentId", ParseUUIDPipe) documentId: string,
    @Param("linkId", ParseUUIDPipe) linkId: string,
  ) {
    return this.links.regenerate(request.user.id, documentId, linkId);
  }
  @Delete(":linkId")
  @HttpCode(204)
  @ApiHeader({ name: "X-CSRF-Token", required: true })
  @ApiOperation({
    summary: "Owner permanently revokes a public link; idempotent",
  })
  @ApiNoContentResponse()
  async revoke(
    @Req() request: AuthRequest,
    @Param("documentId", ParseUUIDPipe) documentId: string,
    @Param("linkId", ParseUUIDPipe) linkId: string,
  ) {
    await this.links.revoke(request.user.id, documentId, linkId);
  }
}
@ApiTags("Public downloads")
@Public()
@Controller("public-shares")
export class PublicDownloadsController {
  private readonly logger = new Logger(PublicDownloadsController.name);
  constructor(private readonly links: PublicLinksService) {}
  @Post("resolve")
  @HttpCode(200)
  @Throttle({ default: { limit: 12, ttl: 60000 } })
  @ApiHeader({ name: "X-CSRF-Token", required: true })
  @ApiOperation({
    summary:
      "Open a public link without sign-in; token and optional password in JSON body, never URL; no quota consumed",
  })
  resolve(@Body() dto: UsePublicLinkDto, @Req() request: AuthRequest) {
    return this.links.resolve(dto, request.user?.id);
  }
  @Post("download")
  @HttpCode(200)
  @Throttle({ default: { limit: 12, ttl: 60000 } })
  @ApiHeader({ name: "X-CSRF-Token", required: true })
  @ApiOperation({
    summary:
      "Anonymous download with token and optional password; atomically claims one quota slot and audits usage",
  })
  @ApiOkResponse({ schema: { type: "string", format: "binary" } })
  async download(
    @Req() request: AuthRequest,
    @Body() dto: UsePublicLinkDto,
    @Res({ passthrough: true }) response: Response,
  ) {
    const { document, stream } = await this.links.download(dto, request.user?.id);
    response.setHeader(
      "Content-Security-Policy",
      "sandbox; default-src 'none'",
    );
    response.setHeader("Referrer-Policy", "no-referrer");
    const file = new StreamableFile(stream, {
      type: document.mimeType,
      length: document.sizeBytes,
      disposition: contentDisposition(document.originalName, {
        type: "attachment",
      }),
    });
    file.setErrorLogger(() =>
      this.logger.warn("Public document stream interrupted"),
    );
    return file;
  }
}
