import { PublicLinksModule } from "../public-links/public-links.module";
import { Module } from "@nestjs/common";
import { AuditModule } from "../audit/audit.module";
import { PrismaModule } from "../prisma/prisma.module";
import { SharesController } from "./shares.controller";
import { SharesService } from "./shares.service";
@Module({
  imports: [PrismaModule, AuditModule, PublicLinksModule],
  controllers: [SharesController],
  providers: [SharesService],
})
export class SharesModule {}
