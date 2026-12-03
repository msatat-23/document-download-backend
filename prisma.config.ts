import 'dotenv/config';
import { defineConfig, env } from 'prisma/config';

console.log(
  '[Prisma Config] DATABASE_URL exists:',
  Boolean(process.env.DATABASE_URL),
);

export default defineConfig({
  schema: 'prisma/schema.prisma',
  migrations: { path: 'prisma/migrations' },
  datasource: { url: env('DATABASE_URL') },
});
