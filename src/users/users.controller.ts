import { Controller, Get, Query, Req } from "@nestjs/common";
import {
  ApiCookieAuth,
  ApiOperation,
  ApiProperty,
  ApiTags,
} from "@nestjs/swagger";
import { Transform } from "class-transformer";
import { IsOptional, IsString, Matches, MinLength } from "class-validator";
import { Throttle } from "@nestjs/throttler";
import type { AuthRequest } from "../auth/auth-request";
import { PrismaService } from "../prisma/prisma.service";
import { ListDocumentsDto } from "../documents/dto/document.dto";
import { Prisma } from "../generated/prisma/browser";
class SearchUsersDto extends ListDocumentsDto {
  @ApiProperty({
    minLength: 2,
    maxLength: 32,
    description: "Case-insensitive username prefix, minimum 2 characters",
  })
  @IsOptional()
  @IsString()
  @MinLength(2, { message: "Search query must be at least 2 characters" })
  @Transform(({ value }: { value: unknown }) =>
    typeof value === "string" ? value.trim().toLowerCase() : value,
  )
  q?: string;
}
@ApiTags("Users")
@ApiCookieAuth("cookieAuth")
@Controller("users")
export class UsersController {
  constructor(private readonly prisma: PrismaService) { }
  @Get("search")
  @Throttle({ default: { limit: 60, ttl: 60000 } })
  @ApiOperation({
    summary:
      "Search active users by username prefix; returns only id and username, excluding yourself",
  })
  async search(@Req() request: AuthRequest, @Query() query: SearchUsersDto) {

    let where: Prisma.UserWhereInput = {
      deletedAt: null,
      id: { not: request.user.id },
    };

    if (query.q && query.q.length > 0) {
      where.username = { startsWith: query.q.replaceAll("_", "\\_") };
    }

    const items = await this.prisma.user.findMany({
      where,
      select: { id: true, username: true },
      orderBy: [{ username: "asc" }, { id: "asc" }],
      take: Math.min(query.limit, 20),
      skip: (query.page - 1) * Math.min(query.limit, 20),
    });
    return { items, page: query.page, limit: Math.min(query.limit, 20) };
  }
}
