import { Module } from "@nestjs/common";
import { AuditModule } from "../audit/audit.module";
import { PrismaModule } from "../prisma/prisma.module";
import { AuthModule } from "../auth/auth.module";
import { DocumentsModule } from "../documents/documents.module";
import {
  PublicLinksController,
  PublicDownloadsController,
} from "./public-links.controller";
import { PublicLinkUrlsService } from "./public-link-urls.service";
import { PublicLinksService } from "./public-links.service";
@Module({
  imports: [PrismaModule, AuditModule, AuthModule, DocumentsModule],
  controllers: [PublicLinksController, PublicDownloadsController],
  providers: [PublicLinksService, PublicLinkUrlsService],
  exports: [PublicLinkUrlsService],
})
export class PublicLinksModule {}
