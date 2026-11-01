import { Body, Controller, Delete, Get, HttpCode, Logger, Param, ParseUUIDPipe, Patch, Post, Query, Req, Res, StreamableFile, UploadedFile, UseInterceptors } from '@nestjs/common';
import { FileInterceptor } from '@nestjs/platform-express';
import { ApiBody, ApiConsumes, ApiCookieAuth, ApiCreatedResponse, ApiHeader, ApiNoContentResponse, ApiOkResponse, ApiOperation, ApiTags } from '@nestjs/swagger';
import { create as contentDisposition } from 'content-disposition';
import type { Response } from 'express';
import { RequireCsrf } from '../auth/csrf.guard';
import type { AuthRequest } from '../auth/auth-request';
import { DocumentResponseDto, ListDocumentsDto, UpdateDocumentDto } from './dto/document.dto';
import { DocumentsService } from './documents.service';
import { MAX_FILE_BYTES } from './storage.service';

@ApiTags('Documents')
@ApiCookieAuth('cookieAuth')
@Controller('documents')
export class DocumentsController {
  private readonly logger = new Logger(DocumentsController.name);
  constructor(private readonly documents: DocumentsService) {}

  @Post()
  @UseInterceptors(FileInterceptor('file', { limits: { fileSize: MAX_FILE_BYTES, files: 1, fields: 0, parts: 1 } }))
  @ApiConsumes('multipart/form-data')
  @ApiBody({ schema: { type: 'object', required: ['file'], properties: { file: { type: 'string', format: 'binary' } } } })
  @ApiHeader({ name: 'X-CSRF-Token', required: true, description: 'Token from GET /auth/csrf for the current cookies', schema: { type: 'string' } })
  @ApiOperation({ summary: 'Upload a private document (PDF, DOCX, TXT, PNG, JPEG; up to 10 MiB)' })
  @ApiCreatedResponse({ type: DocumentResponseDto })
  upload(@Req() request: AuthRequest, @UploadedFile() file?: Express.Multer.File) {
    return this.documents.upload(request.user.id, file);
  }

  @Get()
  @ApiOperation({ summary: 'List owned documents and active shares with pagination' })
  list(@Req() request: AuthRequest, @Query() query: ListDocumentsDto) {
    return this.documents.list(request.user.id, query);
  }

  @Get(':id')
  @ApiOperation({ summary: 'Read document metadata (does not consume a download)' })
  @ApiOkResponse({ type: DocumentResponseDto })
  get(@Req() request: AuthRequest, @Param('id', ParseUUIDPipe) id: string) {
    return this.documents.get(request.user.id, id);
  }

  @Patch(':id')
  @UseInterceptors(FileInterceptor('file', { limits: { fileSize: MAX_FILE_BYTES, files: 1, fields: 1, parts: 2, fieldSize: 1024 } }))
  @ApiConsumes('multipart/form-data')
  @ApiBody({ schema: { type: 'object', properties: {
    file: { type: 'string', format: 'binary', description: 'Optional replacement file' },
    originalName: { type: 'string', maxLength: 255, description: 'Optional display filename; provide a name or file' },
  } } })
  @ApiHeader({ name: 'X-CSRF-Token', required: true, description: 'Token from GET /auth/csrf for the current cookies', schema: { type: 'string' } })
  @ApiOperation({ summary: 'Rename or replace a document (owner or active WRITE share)' })
  @ApiOkResponse({ type: DocumentResponseDto })
  update(@Req() request: AuthRequest, @Param('id', ParseUUIDPipe) id: string, @Body() dto: UpdateDocumentDto, @UploadedFile() file?: Express.Multer.File) {
    return this.documents.update(request.user.id, id, dto, file);
  }

  @Delete(':id')
  @HttpCode(204)
  @ApiHeader({ name: 'X-CSRF-Token', required: true, description: 'Token from GET /auth/csrf for the current cookies', schema: { type: 'string' } })
  @ApiOperation({ summary: 'Owner soft-deletes a document and revokes its active shares atomically' })
  @ApiNoContentResponse()
  async softDelete(@Req() request: AuthRequest, @Param('id', ParseUUIDPipe) id: string) {
    await this.documents.softDelete(request.user.id, id);
  }

  @Get(':id/content')
  @RequireCsrf()
  @ApiHeader({ name: 'X-CSRF-Token', required: true, description: 'Token from GET /auth/csrf for the current cookies', schema: { type: 'string' } })
  @ApiOperation({ summary: 'Preview file bytes; shared previews consume a download slot' })
  @ApiOkResponse({ schema: { type: 'string', format: 'binary' } })
  content(@Req() request: AuthRequest, @Param('id', ParseUUIDPipe) id: string, @Res({ passthrough: true }) response: Response) {
    return this.transfer(request, id, response, true);
  }

  @Get(':id/download')
  @RequireCsrf()
  @ApiHeader({ name: 'X-CSRF-Token', required: true, description: 'Token from GET /auth/csrf for the current cookies', schema: { type: 'string' } })
  @ApiOperation({ summary: 'Download file; owner unlimited, active shares respect maxDownloads' })
  @ApiOkResponse({ schema: { type: 'string', format: 'binary' } })
  download(@Req() request: AuthRequest, @Param('id', ParseUUIDPipe) id: string, @Res({ passthrough: true }) response: Response) {
    return this.transfer(request, id, response, false);
  }

  private async transfer(request: AuthRequest, id: string, response: Response, inline: boolean) {
    const { document, stream } = await this.documents.openFile(request.user.id, id, inline, request.method === 'HEAD');
    response.setHeader('Content-Security-Policy', "sandbox; default-src 'none'");
    const options = {
      type: document.mimeType, length: document.sizeBytes,
      disposition: contentDisposition(document.originalName, { type: inline ? 'inline' : 'attachment' }),
    };
    const file = stream ? new StreamableFile(stream, options) : new StreamableFile(Buffer.alloc(0), options);
    file.setErrorLogger(() => this.logger.warn('Document stream interrupted')); // No private path in logs.
    return file;
  }
}
