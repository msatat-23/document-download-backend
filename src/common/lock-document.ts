import { NotFoundException } from '@nestjs/common';
import { Prisma } from '../generated/prisma/client';

// All share mutations, document mutations and transfer admissions use this order.
export async function lockDocument(tx: Prisma.TransactionClient, documentId: string, actors: string[]) {
  const target = await tx.document.findUnique({ where: { id: documentId }, select: { ownerId: true } });
  if (!target) throw new NotFoundException('Document not found');
  const ids = [...new Set([...actors, target.ownerId])].sort();
  await tx.$queryRaw`SELECT id FROM users WHERE id IN (${Prisma.join(ids.map(id => Prisma.sql`${id}::uuid`))}) ORDER BY id FOR SHARE`;
  await tx.$queryRaw`SELECT id FROM documents WHERE id = ${documentId}::uuid FOR UPDATE`;
}
