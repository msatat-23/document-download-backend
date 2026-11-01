import { ApiProperty, ApiPropertyOptional } from "@nestjs/swagger";
import { IsEnum, IsOptional, IsUUID } from "class-validator";
import { AuditAction } from "../../generated/prisma/client";
import { ListDocumentsDto } from "../../documents/dto/document.dto";

export class ListAuditLogsDto extends ListDocumentsDto {
  @ApiPropertyOptional({ enum: AuditAction })
  @IsOptional()
  @IsEnum(AuditAction)
  action?: AuditAction;
}
export class ListMyAuditLogsDto extends ListAuditLogsDto {
  @ApiPropertyOptional({ format: "uuid", description: "Filter your own activity by document" })
  @IsOptional()
  @IsUUID()
  documentId?: string;
}
export class AuditLogResponseDto {
  @ApiProperty({ type: String, format: "uuid" })
  id!: string;
  @ApiProperty({ type: String, nullable: true, description: "Current username from the actor record" }) actorUsername!: string | null;
  @ApiProperty({ type: String, nullable: true, description: "Current originalName from the document record; hidden for non-owner denied requests" }) documentTitle!: string | null;
  @ApiProperty({ enum: ["IDENTIFIED", "UNIDENTIFIED"], description: "UNIDENTIFIED means no verified actor was recorded" }) actorStatus!: "IDENTIFIED" | "UNIDENTIFIED";
  @ApiProperty({ enum: ["AVAILABLE", "NOT_APPLICABLE", "HIDDEN", "UNAVAILABLE"] }) documentStatus!: "AVAILABLE" | "NOT_APPLICABLE" | "HIDDEN" | "UNAVAILABLE";
  @ApiProperty({ enum: AuditAction }) action!: AuditAction;
  @ApiProperty({ type: Object, nullable: true, additionalProperties: true }) metadata!: Record<string, unknown> | null;
  @ApiProperty({ type: String, format: "date-time" }) createdAt!: Date;
}
export class AuditLogsPageDto {
  @ApiProperty({ type: [AuditLogResponseDto] })
  items!: AuditLogResponseDto[];

  @ApiProperty({ type: Number })
  page!: number;

  @ApiProperty({ type: Number })
  limit!: number;

  @ApiProperty({ type: Boolean })
  hasNextPage!: boolean;
}