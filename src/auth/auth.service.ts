import { randomUUID } from "node:crypto";
import {
  ConflictException,
  Injectable,
  UnauthorizedException,
} from "@nestjs/common";
import { JwtService } from "@nestjs/jwt";
import { AuditService } from "../audit/audit.service";
import { PrismaService } from "../prisma/prisma.service";
import { Prisma } from "../generated/prisma/client";
import { PasswordService } from "./password.service";
import { LoginDto, RegisterDto } from "./dto/auth.dto";

const publicFields = {
  id: true,
  username: true,
  email: true,
  createdAt: true,
} as const;

@Injectable()
export class AuthService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly passwords: PasswordService,
    private readonly jwt: JwtService,
    private readonly audit: AuditService,
  ) { }

  async register(dto: RegisterDto) {
    const passwordHash = await this.passwords.hash(dto.password);
    try {
      const user = await this.prisma.$transaction(async (tx) => {
        const created = await tx.user.create({
          data: { email: dto.email, username: dto.username, passwordHash },
          select: { ...publicFields, tokenVersion: true },
        });
        await this.audit.record(
          { actorId: created.id, action: "USER_REGISTERED" },
          tx,
        );
        return created;
      });
      return this.issueToken(user);
    } catch (error) {
      if (
        error instanceof Prisma.PrismaClientKnownRequestError &&
        error.code === "P2002"
      )
        throw new ConflictException("Email or username is already registered");
      throw error;
    }
  }

  async login(dto: LoginDto) {
    const user = await this.prisma.user.findUnique({
      where: { email: dto.email },
    });
    const validPassword = await this.passwords.verify(
      dto.password,
      user?.passwordHash ?? await this.passwords.getDummyHash()
    );
    if (!user || user.deletedAt || !validPassword)
      throw new UnauthorizedException("Invalid email or password");
    await this.audit.record({ actorId: user.id, action: "USER_LOGGED_IN" });
    return this.issueToken(user);
  }

  async logout(userId: string) {
    await this.prisma.$transaction(async (tx) => {
      await tx.user.update({
        where: { id: userId },
        data: { tokenVersion: { increment: 1 } },
      });
      await this.audit.record(
        { actorId: userId, action: "USER_LOGGED_OUT" },
        tx,
      );
    });
  }

  private async issueToken(user: {
    id: string;
    username: string;
    email: string;
    createdAt: Date;
    tokenVersion: number;
  }) {
    const token = await this.jwt.signAsync({
      sub: user.id,
      version: user.tokenVersion,
      jti: randomUUID(),
    });
    return {
      token,
      user: {
        id: user.id,
        username: user.username,
        email: user.email,
        createdAt: user.createdAt,
      },
    };
  }
}
