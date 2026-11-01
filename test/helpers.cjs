require("dotenv/config");
const { randomUUID } = require("node:crypto");
const { PrismaPg } = require("@prisma/adapter-pg");
const { PrismaClient } = require("../dist/generated/prisma/client");

let testStarted = new Date();
function configureTest(production = false) {
  testStarted = new Date();
  const url = process.env.TEST_DATABASE_URL;
  if (!url || !new URL(url).pathname.endsWith("_test"))
    throw new Error(
      "Set TEST_DATABASE_URL to a dedicated database ending in _test",
    );
  process.env.DATABASE_URL = url;
  process.env.NODE_ENV = production ? "production" : "test";
  process.env.APP_ORIGIN = production
    ? "https://api.example.test"
    : "http://localhost:3199";
  process.env.FRONTEND_ORIGINS = production
    ? "https://app.example.test"
    : "http://localhost:5173";
  process.env.COOKIE_SAME_SITE = production ? "none" : "lax";
  process.env.TRUST_PROXY = "";
  process.env.JWT_SECRET = randomUUID() + randomUUID();
  process.env.SWAGGER_USERNAME = "test-docs";
  process.env.SWAGGER_PASSWORD = "test-docs-password-only";
  return new PrismaClient({
    adapter: new PrismaPg({
      connectionString: url,
      options: "-c timezone=UTC",
    }),
  });
}
async function cleanupTestData(prisma, ids, documentIds = []) {
  if (
    process.env.DATABASE_URL !== process.env.TEST_DATABASE_URL ||
    !new URL(process.env.DATABASE_URL).pathname.endsWith("_test")
  )
    throw new Error("Cleanup is restricted to the dedicated test database");
  await prisma.$transaction(async (tx) => {
    // Test-fixture cleanup only. This bypass is never imported by application code.
    // The table lock and transaction restore protection atomically, even on failure.
    await tx.$executeRawUnsafe(
      "ALTER TABLE audit_logs DISABLE TRIGGER audit_logs_append_only",
    );
    await tx.auditLog.deleteMany({
      where: {
        OR: [
          { actorId: { in: ids } },
          { documentId: { in: documentIds } },
          { actorId: null, createdAt: { gte: testStarted } },
        ],
      },
    });
    await tx.publicShareLink.deleteMany({
      where: { documentId: { in: documentIds } },
    });
    await tx.documentShare.deleteMany({
      where: { documentId: { in: documentIds } },
    });
    await tx.document.deleteMany({ where: { id: { in: documentIds } } });
    await tx.user.deleteMany({ where: { id: { in: ids } } });
    await tx.$executeRawUnsafe(
      "ALTER TABLE audit_logs ENABLE ALWAYS TRIGGER audit_logs_append_only",
    );
  });
}
module.exports = { configureTest, cleanupTestData };
