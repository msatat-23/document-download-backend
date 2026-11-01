import {
  ArgumentsHost,
  Catch,
  ExceptionFilter,
  HttpException,
} from "@nestjs/common";
import type { Request, Response } from "express";
import { AuditService } from "./audit.service";

@Catch(HttpException)
export class SecurityAuditFilter implements ExceptionFilter {
  constructor(private readonly audit: AuditService) {}

  async catch(exception: HttpException, host: ArgumentsHost) {
    const http = host.switchToHttp();
    const request = http.getRequest<Request>();
    const response = http.getResponse<Response>();
    const status = exception.getStatus();
    if (
      /^\/(auth|documents|users|public-shares|shares|audit-logs)(\/|$)/.test(
        request.path,
      ) &&
      [400, 401, 403, 404, 409, 413, 429].includes(status)
    ) {
      await this.audit.denied(request, status);
    }
    const body = exception.getResponse();
    response
      .status(status)
      .json(
        typeof body === "string" ? { statusCode: status, message: body } : body,
      );
  }
}
