import {
  Body,
  Controller,
  Delete,
  Get,
  HttpCode,
  Param,
  ParseUUIDPipe,
  Patch,
  Post,
  Query,
  Req,
} from "@nestjs/common";
import {
  ApiBody,
  ApiCookieAuth,
  ApiCreatedResponse,
  ApiHeader,
  ApiNoContentResponse,
  ApiOkResponse,
  ApiOperation,
  ApiTags,
} from "@nestjs/swagger";
import { Throttle } from "@nestjs/throttler";
import type { AuthRequest } from "../auth/auth-request";
import {
  CreateShareDto,
  ListSharesDto,
  ListOutgoingSharesDto,
  OutgoingSharesPageDto,
  ShareResponseDto,
  UpdateShareDto,
} from "./dto/share.dto";
import { SharesService } from "./shares.service";

@ApiTags("Shares")
@ApiCookieAuth("cookieAuth")
@Controller()
export class SharesController {
  constructor(private readonly shares: SharesService) {}

  @Get("shares/outgoing")
  @ApiOperation({
    summary:
      "Owner lists shared documents once each, including recipient grants and public links; supports audience and history filters",
  })
  @ApiOkResponse({ type: OutgoingSharesPageDto })
  listOutgoing(
    @Req() request: AuthRequest,
    @Query() query: ListOutgoingSharesDto,
  ) {
    return this.shares.listOutgoing(request.user.id, query);
  }

  @Post("documents/:documentId/shares")
  @Throttle({ default: { limit: 30, ttl: 60000 } })
  @ApiHeader({
    name: "X-CSRF-Token",
    required: true,
    description: "Token from GET /auth/csrf for the current cookies",
    schema: { type: "string" },
  })
  @ApiOperation({
    summary:
      "Owner shares atomically with 1-20 selected users; renews their expired/revoked grants",
  })
  @ApiCreatedResponse({
    description:
      "Object with items: an array of the created or renewed recipient shares",
  })
  create(
    @Req() request: AuthRequest,
    @Param("documentId", ParseUUIDPipe) documentId: string,
    @Body() dto: CreateShareDto,
  ) {
    return this.shares.create(request.user.id, documentId, dto);
  }

  @Get("documents/:documentId/shares")
  @ApiOperation({ summary: "Owner lists recipient-specific shares" })
  @ApiOkResponse({ description: "Paginated share records" })
  list(
    @Req() request: AuthRequest,
    @Param("documentId", ParseUUIDPipe) documentId: string,
    @Query() query: ListSharesDto,
  ) {
    return this.shares.list(request.user.id, documentId, query);
  }

  @Patch("documents/:documentId/shares/:shareId")
  @Throttle({ default: { limit: 30, ttl: 60000 } })
  @ApiHeader({
    name: "X-CSRF-Token",
    required: true,
    description: "Token from GET /auth/csrf for the current cookies",
    schema: { type: "string" },
  })
  @ApiOperation({
    summary:
      "Owner updates an active share without resetting download usage; null removes expiry or cap",
  })
  @ApiBody({ type: UpdateShareDto })
  @ApiOkResponse({ type: ShareResponseDto })
  update(
    @Req() request: AuthRequest,
    @Param("documentId", ParseUUIDPipe) documentId: string,
    @Param("shareId", ParseUUIDPipe) shareId: string,
    @Body() dto: UpdateShareDto,
  ) {
    return this.shares.update(request.user.id, documentId, shareId, dto);
  }

  @Delete("documents/:documentId/shares/:shareId")
  @HttpCode(204)
  @Throttle({ default: { limit: 30, ttl: 60000 } })
  @ApiHeader({
    name: "X-CSRF-Token",
    required: true,
    description: "Token from GET /auth/csrf for the current cookies",
    schema: { type: "string" },
  })
  @ApiOperation({
    summary: "Owner revokes a share; repeated revocation returns 204",
  })
  @ApiNoContentResponse()
  async revoke(
    @Req() request: AuthRequest,
    @Param("documentId", ParseUUIDPipe) documentId: string,
    @Param("shareId", ParseUUIDPipe) shareId: string,
  ) {
    await this.shares.revoke(request.user.id, documentId, shareId);
  }
}
