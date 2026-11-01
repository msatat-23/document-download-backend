import { ApiProperty, ApiPropertyOptional } from "@nestjs/swagger";
import { Transform, Type } from "class-transformer";
import {
  IsInt,
  IsOptional,
  IsString,
  Matches,
  Max,
  MaxLength,
  Min,
  MinLength,
} from "class-validator";

export class ListDocumentsDto {
  @ApiPropertyOptional({ default: 1, minimum: 1 })
  @Type(() => Number)
  @IsInt()
  @Min(1)
  @Max(1000000)
  page = 1;

  @ApiPropertyOptional({ default: 20, minimum: 1, maximum: 100 })
  @Type(() => Number)
  @IsInt()
  @Min(1)
  @Max(100)
  limit = 20;
}

export class UpdateDocumentDto {
  @ApiPropertyOptional({
    description: "Optional display filename",
    maxLength: 255,
  })
  @IsOptional()
  @Transform(({ value }: { value: unknown }) =>
    typeof value === "string" ? value.trim().normalize("NFC") : value,
  )
  @IsString()
  @MinLength(1)
  @MaxLength(255)
  @Matches(/^[^\/\\\x00-\x1f\x7f]+$/, {
    message:
      "originalName must be a filename without paths or control characters",
  })
  originalName?: string;
}

export class DocumentResponseDto {
  @ApiProperty({
    enum: ["OWNER", "READ", "WRITE"],
    description:
      "Effective access for the caller; authoritative enforcement remains on the server",
  })
  access!: "OWNER" | "READ" | "WRITE";
  @ApiProperty({ format: "uuid" }) id!: string;
  @ApiProperty({ format: "uuid" }) ownerId!: string;
  @ApiProperty() originalName!: string;
  @ApiProperty() mimeType!: string;
  @ApiProperty() sizeBytes!: number;
  @ApiProperty({ type: String, format: "date-time" }) createdAt!: Date;
  @ApiProperty({ type: String, format: "date-time" }) updatedAt!: Date;
}
