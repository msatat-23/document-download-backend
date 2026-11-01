const { test } = require("node:test");
const assert = require("node:assert/strict");
const { randomUUID, randomBytes, createHash } = require("node:crypto");
const request = require("supertest");
const { withCsrf } = require("./csrf-client.cjs");
require("reflect-metadata");
const { configureTest, cleanupTestData } = require("./helpers.cjs");
const prisma = configureTest();
const { createApp } = require("../dist/create-app");
const { config } = require("../dist/config");
test("outgoing shared documents include people and public links with safe document pagination", async (t) => {
  const app = await createApp();
  app.useLogger(false);
  await app.listen(0, "127.0.0.1");
  const api = withCsrf(request(app.getHttpServer()));
  const domain = randomUUID() + ".outgoing.test";
  const people = {};
  const documents = [];
  const tokens = [];
  let index = 0;
  const makeDoc = async (name, ownerId = people.owner.id, deletedAt = null) => {
    const doc = await prisma.document.create({
      data: {
        ownerId,
        originalName: name + ".txt",
        storageKey: randomUUID(),
        mimeType: "text/plain",
        sizeBytes: 12,
        createdAt: new Date(Date.UTC(2026, 0, 1, 0, 0, index++)),
        deletedAt,
      },
    });
    documents.push(doc.id);
    return doc;
  };
  const grant = (doc, person, extra = {}) =>
    prisma.documentShare.create({
      data: {
        documentId: doc.id,
        userId: person?.id ?? null,
        permission: "READ",
        ...extra,
      },
    });
  const link = (doc, extra = {}) => {
    const token = randomBytes(32).toString("base64url");
    tokens.push(token);
    return prisma.publicShareLink.create({
      data: {
        documentId: doc.id,
        tokenHash: createHash("sha256").update(token).digest("hex"),
        ...extra,
      },
    });
  };
  const list = (query = {}, role = "owner") =>
    api.get("/shares/outgoing").set("Cookie", people[role].cookie).query(query);
  try {
    for (const role of ["owner", "reader", "other"]) {
      const response = await api
        .post("/auth/register")
        .csrf()
        .send({
          username: role + "_" + domain.slice(0, 8),
          email: role + "@" + domain,
          password: "outgoing test password",
        })
        .expect(201);
      people[role] = {
        ...response.body,
        cookie: response.headers["set-cookie"][0].split(";")[0],
      };
    }
    const privateDoc = await makeDoc("private");
    const legacy = await makeDoc("legacy");
    await grant(legacy, null, { revokedAt: new Date() });
    const selected = await makeDoc("people only");
    await grant(selected, people.reader);
    const publicOnly = await makeDoc("public only");
    await link(publicOnly);
    const both = await makeDoc("both");
    await grant(both, people.reader, { permission: "WRITE" });
    await grant(both, people.other, { expiresAt: new Date("2000-01-01") });
    const { PasswordService } = require("../dist/auth/password.service");
    const passwordHash = await app
      .get(PasswordService)
      .hash("private link password");
    await link(both, { passwordHash });
    const exhausted = await makeDoc("exhausted");
    await link(exhausted, { maxDownloads: 1, downloadCount: 1 });
    const expired = await makeDoc("expired");
    await grant(expired, people.reader, { expiresAt: new Date("2000-01-01") });
    const revoked = await makeDoc("revoked");
    await link(revoked, { revokedAt: new Date() });
    const unavailable = await makeDoc("unavailable account");
    await grant(unavailable, people.other);
    await prisma.user.update({
      where: { id: people.other.id },
      data: { deletedAt: new Date() },
    });
    const deleted = await makeDoc(
      "deleted document",
      people.owner.id,
      new Date(),
    );
    await link(deleted);
    const foreign = await makeDoc("not owned", people.reader.id);
    await grant(foreign, people.owner);
    const many = await makeDoc("many recipients");
    const ownerRecord = await prisma.user.findUnique({
      where: { id: people.owner.id },
    });
    const recipients = await Promise.all(
      Array.from({ length: 12 }, (_, i) =>
        prisma.user.create({
          data: {
            username: "extra_" + domain.slice(0, 8) + "_" + i,
            email: `extra${i}@${domain}`,
            passwordHash: ownerRecord.passwordHash,
          },
        }),
      ),
    );
    await prisma.documentShare.createMany({
      data: recipients.map((person) => ({
        documentId: many.id,
        userId: person.id,
        permission: "READ",
      })),
    });
    await t.test(
      "requires authentication and validates filters/pagination strictly",
      async () => {
        await api.get("/shares/outgoing").expect(401);
        for (const query of [
          { page: 0 },
          { limit: 101 },
          { audience: "everyone" },
          { status: "revoked" },
          { ownerId: people.reader.id },
        ])
          await list(query).expect(400);
      },
    );
    await t.test(
      "groups once per owned document, includes public-only documents and excludes inactive/deleted/legacy/foreign records",
      async () => {
        const result = await list().expect(200);
        assert.equal(result.headers["cache-control"], "no-store");
        const expected = [selected, publicOnly, both, exhausted, many]
          .map((d) => d.id)
          .sort();
        assert.deepEqual(result.body.items.map((d) => d.id).sort(), expected);
        assert.equal(result.body.total, 5);
        assert.equal(result.body.totalPages, 1);
        assert.equal(result.body.hasNextPage, false);
        assert.ok(Date.parse(result.body.asOf));
        const mixed = result.body.items.find((d) => d.id === both.id);
        assert.equal(mixed.access, "OWNER");
        assert.equal(mixed.recipients.total, 1);
        assert.equal(
          mixed.recipients.items[0].recipient.username,
          people.reader.username,
        );
        assert.equal(mixed.recipients.items[0].permission, "WRITE");
        assert.equal(mixed.publicLinks.items[0].passwordProtected, true);
        const publicDocument = result.body.items.find(
          (d) => d.id === publicOnly.id,
        );
        assert.equal(publicDocument.recipients.total, 0);
        assert.equal(publicDocument.publicLinks.total, 1);
        assert.equal(
          result.body.items.find((d) => d.id === exhausted.id).publicLinks
            .items[0].state,
          "ACTIVE",
        );
      },
    );
    await t.test(
      "filters by sharing type and includes history only when explicitly requested",
      async () => {
        const peopleList = await list({ audience: "people" }).expect(200);
        assert.deepEqual(
          peopleList.body.items.map((d) => d.id).sort(),
          [selected, both, many].map((d) => d.id).sort(),
        );
        const publicList = await list({ audience: "public" }).expect(200);
        assert.deepEqual(
          publicList.body.items.map((d) => d.id).sort(),
          [publicOnly, both, exhausted].map((d) => d.id).sort(),
        );
        const history = await list({ status: "all" }).expect(200);
        assert.equal(history.body.total, 8);
        assert.equal(
          history.body.items.find((d) => d.id === expired.id).recipients
            .items[0].state,
          "EXPIRED",
        );
        assert.equal(
          history.body.items.find((d) => d.id === revoked.id).publicLinks
            .items[0].state,
          "REVOKED",
        );
        assert.equal(
          history.body.items.find((d) => d.id === unavailable.id).recipients
            .items[0].state,
          "RECIPIENT_UNAVAILABLE",
        );
        assert.equal(
          history.body.items.find((d) => d.id === both.id).recipients.total,
          2,
        );
      },
    );
    await t.test(
      "paginates documents without duplicates or dropped public-only rows",
      async () => {
        const ids = [];
        for (let page = 1; page <= 3; page++) {
          const result = await list({ page, limit: 2 }).expect(200);
          assert.equal(result.body.total, 5);
          assert.equal(result.body.totalPages, 3);
          assert.equal(result.body.hasNextPage, page < 3);
          ids.push(...result.body.items.map((d) => d.id));
        }
        assert.equal(ids.length, 5);
        assert.equal(new Set(ids).size, 5);
      },
    );
    await t.test(
      "bounds nested previews, exposes complete counts and supports existing drill-down routes",
      async () => {
        const result = await list().expect(200);
        const item = result.body.items.find((d) => d.id === many.id);
        assert.equal(item.recipients.items.length, 10);
        assert.equal(item.recipients.total, 12);
        assert.equal(item.recipients.hasMore, true);
        const full = await api
          .get(`/documents/${many.id}/shares?limit=20`)
          .set("Cookie", people.owner.cookie)
          .expect(200);
        assert.equal(full.body.items.length, 12);
      },
    );
    await t.test(
      "never leaks secrets or another ownerâ€™s sharing; does not log overview visits but records denials",
      async () => {
        const own = await list({ status: "all" }).expect(200);
        const serialized = JSON.stringify(own.body);
        for (const secret of [
          passwordHash,
          ...tokens,
          "storageKey",
          "storage_key",
          "tokenHash",
          "passwordHash",
          "password_hash",
          "token_hash",
          "deletedAt",
          people.owner.email,
          people.reader.email,
        ])
          assert.ok(
            !serialized.includes(secret),
            "Leaked " + secret.slice(0, 15),
          );
        const other = await list({}, "reader").expect(200);
        assert.deepEqual(
          other.body.items.map((d) => d.id),
          [foreign.id],
        );
        assert.equal(
          other.body.items[0].recipients.items[0].recipient.id,
          people.owner.id,
        );
        assert.equal(
          await prisma.auditLog.count({
            where: { actorId: people.owner.id, action: "OUTGOING_SHARES_LISTED" },
          }),
          0,
        );
        assert.ok(
          (await prisma.auditLog.count({
            where: {
              action: "ACCESS_DENIED",
              metadata: { path: ["route"], equals: "/shares/outgoing" },
            },
          })) > 0,
        );
      },
    );
    await t.test(
      "OpenAPI registers the complete response graph without dangling schema references",
      async () => {
        const docs = await api
          .get("/docs-json")
          .auth(config.swaggerUsername, config.swaggerPassword)
          .expect(200);
        const schemas = docs.body.components.schemas;
        assert.equal(
          docs.body.paths["/shares/outgoing"].get.responses["200"].content[
            "application/json"
          ].schema.$ref,
          "#/components/schemas/OutgoingSharesPageDto",
        );
        for (const name of [
          "OutgoingSharesPageDto",
          "OutgoingDocumentResponseDto",
          "OutgoingRecipientsDto",
          "OutgoingPublicLinksDto",
        ])
          assert.ok(schemas[name], name);
      },
    );
  } finally {
    const users = await prisma.user.findMany({
      where: { email: { endsWith: "@" + domain } },
      select: { id: true },
    });
    await cleanupTestData(
      prisma,
      users.map((u) => u.id),
      documents,
    );
    await app.close();
    await prisma.$disconnect();
  }
});
