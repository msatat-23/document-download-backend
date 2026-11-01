import { CanActivate, ExecutionContext, ForbiddenException, Injectable, SetMetadata } from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import type { Request } from 'express';
import { config } from '../config';
import { CsrfService } from './csrf.service';

export const RequireCsrf = () => SetMetadata('requireCsrf', true);
export const CsrfBootstrap = () => SetMetadata('csrfBootstrap', true);
@Injectable()
export class CsrfGuard implements CanActivate {
  constructor(private readonly reflector: Reflector, private readonly csrf: CsrfService) {}
  canActivate(context: ExecutionContext): boolean {
    const request = context.switchToHttp().getRequest<Request>();
    if (request.method === 'OPTIONS') return true;
    const bootstrap = this.reflector.getAllAndOverride<boolean>('csrfBootstrap', [context.getHandler(), context.getClass()]);
    if (request.method === 'HEAD' && !bootstrap) return true;
    const required = this.reflector.getAllAndOverride<boolean>('requireCsrf', [context.getHandler(), context.getClass()]);
    if (request.method === 'GET' && !required && !bootstrap) return true;
    const origin = request.get('Origin');
    if ((origin && !config.allowedOrigins.includes(origin)) || (!origin && request.get('Sec-Fetch-Site') === 'cross-site')) {
      throw new ForbiddenException('Origin is not allowed');
    }
    if (!bootstrap && !this.csrf.verify(request)) {
      throw new ForbiddenException({ statusCode: 403, code: 'CSRF_INVALID', message: 'Security token expired or changed. Please try again.' });
    }
    return true;
  }
}
