import { UsersModule } from "./users/users.module";
import { PublicLinksModule } from "./public-links/public-links.module";
import { Module } from "@nestjs/common";
import { APP_GUARD, APP_FILTER } from "@nestjs/core";
import { ThrottlerGuard, ThrottlerModule } from "@nestjs/throttler";
import { AuditModule } from "./audit/audit.module";
import { SecurityAuditFilter } from "./audit/security-audit.filter";
import { SharesModule } from "./shares/shares.module";
import { DocumentsModule } from "./documents/documents.module";
import { AuthModule } from "./auth/auth.module";
import { AuthGuard } from "./auth/auth.guard";
import { CsrfGuard } from "./auth/csrf.guard";

@Module({
  imports: [
    UsersModule,
    PublicLinksModule,
    AuditModule,
    AuthModule,
    DocumentsModule,
    SharesModule,
    ThrottlerModule.forRoot([{ ttl: 60000, limit: 120 }]),
  ],
  providers: [
    { provide: APP_FILTER, useClass: SecurityAuditFilter },
    { provide: APP_GUARD, useClass: CsrfGuard },
    { provide: APP_GUARD, useClass: ThrottlerGuard },
    { provide: APP_GUARD, useExisting: AuthGuard },
  ],
})
export class AppModule {}
