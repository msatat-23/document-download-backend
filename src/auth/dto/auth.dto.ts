import { ApiProperty } from "@nestjs/swagger";
import { Transform } from "class-transformer";
import {
  IsEmail,
  Matches,
  IsString,
  MaxLength,
  MinLength,
} from "class-validator";

export class LoginDto {
  @ApiProperty({ example: "user@example.com", maxLength: 254 })
  @Transform(({ value }: { value: unknown }) =>
    typeof value === "string" ? value.trim().toLowerCase() : value,
  )
  @IsEmail()
  @MaxLength(254)
  email!: string;

  @ApiProperty({ format: "password", maxLength: 128 })
  @IsString()
  @MinLength(8)
  @MaxLength(128)
  password!: string;
}

export class RegisterDto extends LoginDto {
  @ApiProperty({
    minLength: 3,
    maxLength: 32,
    example: "alex_morgan",
    description:
      "Unique, case-insensitive username: letters, digits and underscores",
  })
  @Transform(({ value }: { value: unknown }) =>
    typeof value === "string" ? value.trim().toLowerCase() : value,
  )
  @IsString()
  @Matches(/^[a-z0-9_]{3,32}$/, {
    message: "username must contain 3-32 letters, digits or underscores",
  })
  username!: string;

  @ApiProperty({ format: "password", minLength: 8, maxLength: 128 })
  @MinLength(8)
  declare password: string;
}

export class UserResponseDto {
  @ApiProperty({ example: "alex_morgan" }) username!: string;
  @ApiProperty({ format: "uuid" })
  id!: string;
  @ApiProperty({ example: "user@example.com" })
  email!: string;
  @ApiProperty({ type: String, format: "date-time" })
  createdAt!: Date;
}
