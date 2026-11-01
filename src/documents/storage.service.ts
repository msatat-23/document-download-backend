import { BadRequestException, FileTypeValidator, Injectable, Logger, NotFoundException, OnModuleInit, ServiceUnavailableException } from '@nestjs/common';
import { randomUUID } from 'node:crypto';
import { mkdir, open, unlink, writeFile } from 'node:fs/promises';
import { basename, extname, join } from 'node:path';
import { config } from '../config';

export const MAX_FILE_BYTES = 10 * 1024 * 1024;
const mimeByExtension: Record<string, string> = {
  '.pdf': 'application/pdf', '.docx': 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
  '.png': 'image/png', '.jpg': 'image/jpeg', '.jpeg': 'image/jpeg', '.txt': 'text/plain',
};
export interface PreparedFile { originalName: string; mimeType: string; buffer: Buffer; }

@Injectable()
export class StorageService implements OnModuleInit {
  private readonly logger = new Logger(StorageService.name);

  async onModuleInit() { await mkdir(config.storagePath, { recursive: true, mode: 0o700 }); }

  async prepare(file?: Express.Multer.File): Promise<PreparedFile> {
    if (!file) throw new BadRequestException('A file is required');
    if (!file.buffer.length) throw new BadRequestException('Empty files are not supported');
    const originalName = basename(file.originalname.replace(/\\/g, '/')).normalize('NFC').trim();
    if (!originalName || originalName.length > 255 || /[\x00-\x1f\x7f]/.test(originalName)) throw new BadRequestException('Invalid file name');
    const extension = extname(originalName).toLowerCase();
    const mimeType = mimeByExtension[extension];
    if (!mimeType) throw new BadRequestException('Supported files: PDF, DOCX, TXT, PNG and JPEG');
    if (extension === '.txt') {
      let text: string;
      try { text = new TextDecoder('utf-8', { fatal: true }).decode(file.buffer); }
      catch { throw new BadRequestException('TXT files must contain UTF-8 text'); }
      if (/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/.test(text)) throw new BadRequestException('Invalid text file');
    } else {
      const validator = new FileTypeValidator({ fileType: mimeType });
      if (!await validator.isValid(file)) throw new BadRequestException('File content does not match its extension');
    }
    return { originalName, mimeType, buffer: file.buffer };
  }

  async save(file: PreparedFile): Promise<string> {
    const extension = file.mimeType === 'image/jpeg' ? '.jpg' : extname(file.originalName).toLowerCase();
    const key = randomUUID() + extension;
    try { await writeFile(this.path(key), file.buffer, { flag: 'wx', mode: 0o600 }); }
    catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'EEXIST') await this.discard(key);
      throw new ServiceUnavailableException('Could not store the document');
    }
    return key;
  }

  async open(key: string) {
    try { return await open(this.path(key), 'r'); }
    catch (error) {
      if (error instanceof NotFoundException || (error as NodeJS.ErrnoException).code === 'ENOENT') throw new NotFoundException('Document file is unavailable');
      throw new ServiceUnavailableException('Document file is unavailable');
    }
  }

  async discard(key: string): Promise<void> {
    try { await unlink(this.path(key)); }
    catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'ENOENT') this.logger.warn('A private file could not be cleaned up');
    }
  }

  private path(key: string) {
    if (!/^[a-f0-9-]{36}\.(pdf|docx|txt|png|jpg)$/.test(key)) throw new NotFoundException('Document file is unavailable');
    return join(config.storagePath, key);
  }
}
