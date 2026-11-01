import { ApiProperty, ApiPropertyOptional } from "@nestjs/swagger";
import {
  IsString,
  Matches,
  MaxLength,
  MinLength,
  ValidateIf,
} from "class-validator";
import { ShareOptionsDto } from "../../shares/dto/share.dto";
export class CreatePublicLinkDto extends ShareOptionsDto {
  @ApiPropertyOptional({
    nullable: true,
    minLength: 8,
    maxLength: 128,
    format: "password",
    description: "Optional password; stored only as a salted hash",
  })
  @ValidateIf((_object, value) => value !== undefined && value !== null)
  @IsString()
  @MinLength(8)
  @MaxLength(128)
  password?: string | null;
}
export class UpdatePublicLinkDto extends CreatePublicLinkDto {}
export class UsePublicLinkDto {
  @ApiProperty({
    minLength: 43,
    maxLength: 43,
    description: "256-bit base64url token returned only on link creation",
  })
  @IsString()
  @Matches(/^[A-Za-z0-9_-]{43}$/)
  token!: string;
  @ApiPropertyOptional({ format: "password", maxLength: 128 })
  @ValidateIf((_object, value) => value !== undefined)
  @IsString()
  @MaxLength(128)
  password?: string;
}
