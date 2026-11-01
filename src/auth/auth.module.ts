import { Module } from "@nestjs/common";
import { JwtModule } from "@nestjs/jwt";
import { AuditModule } from "../audit/audit.module";
import { PrismaModule } from "../prisma/prisma.module";
import { config } from "../config";
import { AuthController } from "./auth.controller";
import { CsrfService } from "./csrf.service";
import { AuthService } from "./auth.service";
import { AuthGuard } from "./auth.guard";
import { PasswordService } from "./password.service";

@Module({
  imports: [
    PrismaModule,
    AuditModule,
    JwtModule.register({
      secret: config.jwtSecret,
      signOptions: {
        algorithm: "HS256",
        expiresIn: config.tokenTtlSeconds,
        issuer: "document-download",
        audience: "document-download-api",
      },
      verifyOptions: {
        algorithms: ["HS256"],
        issuer: "document-download",
        audience: "document-download-api",
      },
    }),
  ],
  controllers: [AuthController],
  providers: [AuthService, PasswordService, AuthGuard, CsrfService],
  exports: [AuthGuard, CsrfService, PasswordService],
})
export class AuthModule {}
