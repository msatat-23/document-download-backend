import { CanActivate, ExecutionContext, Injectable, UnauthorizedException } from "@nestjs/common";
import { Reflector } from "@nestjs/core";
import { PrismaService } from "../prisma/prisma.service";
import { config } from "../config";
import { IS_PUBLIC } from "./public.decorator";
import type { AuthRequest } from "./auth-request";
import { sessionUser } from "./session-user";

@Injectable()
export class AuthGuard implements CanActivate {
  constructor(private readonly reflector: Reflector, private readonly prisma: PrismaService) {}
  async canActivate(context: ExecutionContext): Promise<boolean> {
    const isPublic = this.reflector.getAllAndOverride<boolean>(IS_PUBLIC, [context.getHandler(), context.getClass()]);
    const request = context.switchToHttp().getRequest<AuthRequest>();
    const token: unknown = request.cookies?.[config.cookieName];
    if (typeof token !== "string" || !token) {
      if (isPublic) return true;
      throw new UnauthorizedException("Authentication required");
    }
    const user = await sessionUser(request, this.prisma);
    if (!user) {
      if (isPublic) return true;
      throw new UnauthorizedException("Invalid or expired authentication");
    }
    request.user = user;
    return true;
  }
}
