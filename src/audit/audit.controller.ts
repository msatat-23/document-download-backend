import { Controller, Get, Param, ParseUUIDPipe, Query, Req } from "@nestjs/common";
import { ApiCookieAuth, ApiOkResponse, ApiOperation, ApiTags } from "@nestjs/swagger";
import type { AuthRequest } from "../auth/auth-request";
import { AuditService } from "./audit.service";
import { AuditLogsPageDto, ListAuditLogsDto, ListMyAuditLogsDto } from "./dto/audit.dto";

@ApiTags("Audit logs")
@ApiCookieAuth("cookieAuth")
@Controller()
export class AuditController {
  constructor(private readonly audit: AuditService) {}

  @Get("audit-logs")
  @ApiOperation({ summary: "List only your own recorded activity, newest first" })
  @ApiOkResponse({ type: AuditLogsPageDto })
  listMine(@Req() request: AuthRequest, @Query() query: ListMyAuditLogsDto) {
    return this.audit.listMine(request.user.id, query);
  }

  @Get("documents/:documentId/audit-logs")
  @ApiOperation({ summary: "Owner reads document history, including soft-deleted documents" })
  @ApiOkResponse({ type: AuditLogsPageDto })
  listDocument(@Req() request: AuthRequest, @Param("documentId", ParseUUIDPipe) documentId: string, @Query() query: ListAuditLogsDto) {
    return this.audit.listDocument(request.user.id, documentId, query);
  }
}
