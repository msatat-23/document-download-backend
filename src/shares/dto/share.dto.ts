import { ApiProperty, ApiPropertyOptional } from "@nestjs/swagger";
import {
  ArrayMaxSize,
  ArrayMinSize,
  ArrayUnique,
  IsArray,
  IsEnum,
  IsISO8601,
  IsInt,
  IsIn,
  IsOptional,
  IsUUID,
  Matches,
  Max,
  Min,
  ValidateIf,
} from "class-validator";
import { SharePermission } from "../../generated/prisma/client";
import {
  DocumentResponseDto,
  ListDocumentsDto,
} from "../../documents/dto/document.dto";
export class ShareOptionsDto {
  @ApiPropertyOptional({ nullable: true, type: String, format: "date-time" })
  @ValidateIf((_object, value) => value !== undefined && value !== null)
  @IsISO8601({ strict: true })
  @Matches(/(Z|[+-]\d{2}:\d{2})$/, {
    message: "expiresAt must include a timezone",
  })
  expiresAt?: string | null;
  @ApiPropertyOptional({
    nullable: true,
    type: Number,
    minimum: 1,
    description: "null means unlimited; per recipient for user shares",
  })
  @ValidateIf((_object, value) => value !== undefined && value !== null)
  @IsInt()
  @Min(1)
  @Max(2147483647)
  maxDownloads?: number | null;
}
export class CreateShareDto extends ShareOptionsDto {
  @ApiProperty({ enum: SharePermission })
  @IsEnum(SharePermission)
  permission!: SharePermission;
  @ApiProperty({
    type: [String],
    description:
      "1-20 recipient IDs from GET /users/search; applied atomically",
  })
  @IsArray()
  @ArrayMinSize(1)
  @ArrayMaxSize(20)
  @ArrayUnique()
  @IsUUID("4", { each: true })
  userIds!: string[];
}
export class UpdateShareDto extends ShareOptionsDto {
  @ApiPropertyOptional({ enum: SharePermission })
  @ValidateIf((_object, value) => value !== undefined)
  @IsEnum(SharePermission)
  permission?: SharePermission;
}
export class ListSharesDto extends ListDocumentsDto {}
export class ShareResponseDto {
  @ApiProperty({ format: "uuid" }) id!: string;
  @ApiProperty({ format: "uuid" }) documentId!: string;
  @ApiProperty({ format: "uuid" }) userId!: string;
  @ApiProperty({ example: { id: "uuid", username: "alex_morgan" } })
  recipient!: { id: string; username: string };
  @ApiProperty({ enum: SharePermission }) permission!: SharePermission;
  @ApiProperty({ nullable: true, type: String, format: "date-time" })
  expiresAt!: Date | null;
  @ApiProperty({ nullable: true, type: String, format: "date-time" })
  revokedAt!: Date | null;
  @ApiProperty({ nullable: true, type: Number }) maxDownloads!: number | null;
  @ApiProperty() downloadCount!: number;
  @ApiProperty({ nullable: true, type: Number }) remainingDownloads!:
    | number
    | null;
  @ApiProperty({ type: String, format: "date-time" }) createdAt!: Date;
  @ApiProperty({ type: String, format: "date-time" }) updatedAt!: Date;
}

export class ListOutgoingSharesDto extends ListSharesDto {
  @ApiPropertyOptional({
    enum: ["active", "all"],
    default: "active",
    description:
      "all includes expired/revoked history; soft-deleted documents are always excluded",
  })
  @IsOptional()
  @IsIn(["active", "all"])
  status: "active" | "all" = "active";
  @ApiPropertyOptional({
    enum: ["all", "people", "public"],
    default: "all",
    description: "Filter documents by their sharing type",
  })
  @IsOptional()
  @IsIn(["all", "people", "public"])
  audience: "all" | "people" | "public" = "all";
}
class OutgoingRecipientDto extends ShareResponseDto {
  @ApiProperty({
    enum: ["ACTIVE", "EXPIRED", "REVOKED", "RECIPIENT_UNAVAILABLE"],
  })
  state!: string;
}
class OutgoingPublicLinkDto {
  @ApiProperty({
    nullable: true,
    type: String,
    format: "uri",
    description:
      "Owner-only public URL; null for older digest-only links until explicitly replaced",
  })
  url!: string | null;
  @ApiProperty({ format: "uuid" }) id!: string;
  @ApiProperty({ enum: ["ACTIVE", "EXPIRED", "REVOKED"] }) state!: string;
  @ApiProperty({ nullable: true, type: String, format: "date-time" })
  expiresAt!: Date | null;
  @ApiProperty({ nullable: true, type: String, format: "date-time" })
  revokedAt!: Date | null;
  @ApiProperty({ nullable: true, type: Number }) maxDownloads!: number | null;
  @ApiProperty() downloadCount!: number;
  @ApiProperty() passwordProtected!: boolean;
  @ApiProperty({ type: String, format: "date-time" }) createdAt!: Date;
  @ApiProperty({ type: String, format: "date-time" }) updatedAt!: Date;
}
class OutgoingRecipientsDto {
  @ApiProperty({
    type: [OutgoingRecipientDto],
    description:
      "First 10 matching grants; use the document share list for the rest",
  })
  items!: OutgoingRecipientDto[];
  @ApiProperty() total!: number;
  @ApiProperty() hasMore!: boolean;
}
class OutgoingPublicLinksDto {
  @ApiProperty({
    type: [OutgoingPublicLinkDto],
    description:
      "First 10 matching links with owner-retrievable URLs; no passwords or hashes",
  })
  items!: OutgoingPublicLinkDto[];
  @ApiProperty() total!: number;
  @ApiProperty() hasMore!: boolean;
}
export class OutgoingDocumentResponseDto extends DocumentResponseDto {
  @ApiProperty({ type: OutgoingRecipientsDto })
  recipients!: OutgoingRecipientsDto;
  @ApiProperty({ type: OutgoingPublicLinksDto })
  publicLinks!: OutgoingPublicLinksDto;
}
export class OutgoingSharesPageDto {
  @ApiProperty({ type: [OutgoingDocumentResponseDto] })
  items!: OutgoingDocumentResponseDto[];
  @ApiProperty() page!: number;
  @ApiProperty() limit!: number;
  @ApiProperty() total!: number;
  @ApiProperty() totalPages!: number;
  @ApiProperty() hasNextPage!: boolean;
  @ApiProperty({ type: String, format: "date-time" }) asOf!: Date;
}
