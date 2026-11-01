import { Body, Controller, Get, HttpCode, Post, Req, Res } from '@nestjs/common';
import { ApiCookieAuth, ApiCreatedResponse, ApiHeader, ApiNoContentResponse, ApiOkResponse, ApiOperation, ApiTags } from '@nestjs/swagger';
import { Throttle } from '@nestjs/throttler';
import type { CookieOptions, Response } from 'express';
import { config } from '../config';
import { CsrfBootstrap } from './csrf.guard';
import { CsrfService } from './csrf.service';
import { AuthService } from './auth.service';
import type { AuthRequest } from './auth-request';
import { LoginDto, RegisterDto, UserResponseDto } from './dto/auth.dto';
import { Public } from './public.decorator';

export const authCookieOptions: CookieOptions = {
  httpOnly: true, secure: config.secure, sameSite: config.sameSite, path: '/',
};

@ApiTags('Authentication')
@Controller('auth')
export class AuthController {
  constructor(private readonly auth: AuthService, private readonly csrf: CsrfService) {}

  @Public()
  @Get('csrf')
  @CsrfBootstrap()
  @ApiOperation({ summary: 'Issue an expiring CSRF token bound to this browser session; call before login and protected requests' })
  @ApiOkResponse({ schema: { type: 'object', required: ['csrfToken', 'expiresAt'], properties: { csrfToken: { type: 'string' }, expiresAt: { type: 'string', format: 'date-time' } } } })
  csrfToken(@Req() request: AuthRequest, @Res({ passthrough: true }) response: Response) {
    return this.csrf.issue(request, response);
  }

  @Public()
  @Post('register')
  @Throttle({ default: { limit: 10, ttl: 60000 } })
  @ApiHeader({ name: 'X-CSRF-Token', required: true, description: 'Token from GET /auth/csrf for the current cookies', schema: { type: 'string' } })
  @ApiOperation({ summary: 'Create an account and sign in through an HttpOnly cookie' })
  @ApiCreatedResponse({ type: UserResponseDto })
  async register(@Body() dto: RegisterDto, @Res({ passthrough: true }) response: Response) {
    const result = await this.auth.register(dto);
    this.setCookie(response, result.token);
    return result.user;
  }

  @Public()
  @Post('login')
  @HttpCode(200)
  @Throttle({ default: { limit: 10, ttl: 60000 } })
  @ApiHeader({ name: 'X-CSRF-Token', required: true, description: 'Token from GET /auth/csrf for the current cookies', schema: { type: 'string' } })
  @ApiOperation({ summary: 'Sign in and set an HttpOnly authentication cookie' })
  @ApiOkResponse({ type: UserResponseDto })
  async login(@Body() dto: LoginDto, @Res({ passthrough: true }) response: Response) {
    const result = await this.auth.login(dto);
    this.setCookie(response, result.token);
    return result.user;
  }

  @Get('me')
  @ApiCookieAuth('cookieAuth')
  @ApiOperation({ summary: 'Get the authenticated user' })
  @ApiOkResponse({ type: UserResponseDto })
  me(@Req() request: AuthRequest) { return request.user; }

  @Post('logout')
  @HttpCode(204)
  @ApiCookieAuth('cookieAuth')
  @ApiHeader({ name: 'X-CSRF-Token', required: true, description: 'Token from GET /auth/csrf for the current cookies', schema: { type: 'string' } })
  @ApiOperation({ summary: 'Sign out on all devices and clear this browser cookie' })
  @ApiNoContentResponse()
  async logout(@Req() request: AuthRequest, @Res({ passthrough: true }) response: Response) {
    await this.auth.logout(request.user.id);
    response.clearCookie(config.cookieName, authCookieOptions);
    this.csrf.clear(response);
  }

  private setCookie(response: Response, token: string) {
    response.cookie(config.cookieName, token, { ...authCookieOptions, maxAge: config.tokenTtlSeconds * 1000 });
    this.csrf.rotate(response);
  }
}
