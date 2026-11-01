const { test } = require("node:test");
const assert = require("node:assert/strict");
const { randomUUID, createHash } = require("node:crypto");
const { mkdtemp, rm, unlink } = require("node:fs/promises");
const { tmpdir } = require("node:os");
const { join } = require("node:path");
const request = require("supertest");
const { withCsrf } = require("./csrf-client.cjs");
require("reflect-metadata");
const { configureTest, cleanupTestData } = require("./helpers.cjs");
const prisma = configureTest();
const deferred = () => {
  let resolve;
  const promise = new Promise((r) => (resolve = r));
  return { promise, resolve };
};
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
test("usernames, selected recipients and public share links", async (t) => {
  const folder = await mkdtemp(join(tmpdir(), "public-links-"));
  process.env.STORAGE_PATH = folder;
  const { createApp } = require("../dist/create-app");
  const app = await createApp();
  app.useLogger(false);
  await app.listen(0, "127.0.0.1");
  const api = withCsrf(request(app.getHttpServer()));
  const suffix = randomUUID().slice(0, 8),
    domain = suffix + ".public.test";
  const users = {},
    docs = [];
  const upload = async (name = "public.txt") => {
    const result = await api
      .post("/documents")
      .csrf()
      .set("Cookie", users.owner.cookie)
      .attach("file", Buffer.from("A securely shared document"), name)
      .expect(201);
    docs.push(result.body.id);
    return result.body;
  };
  const create = (id, body = {}) =>
    api
      .post(`/documents/${id}/public-links`)
      .csrf()
      .set("Cookie", users.owner.cookie)
      .send(body);
  const resolve = (token, password) =>
    api
      .post("/public-shares/resolve")
      .csrf()
      .send({ token, ...(password !== undefined ? { password } : {}) });
  const download = (token, password) =>
    api
      .post("/public-shares/download")
      .csrf()
      .send({ token, ...(password !== undefined ? { password } : {}) });
  let document, publicLink, protectedLink;
  try {
    for (const role of ["owner", "reader", "other"]) {
      const username = `Lookup_${suffix}_${role}`;
      const result = await api
        .post("/auth/register")
        .csrf()
        .send({
          username,
          email: role + "@" + domain,
          password: "test account password",
        })
        .expect(201);
      assert.equal(result.body.username, username.toLowerCase());
      users[role] = {
        ...result.body,
        cookie: result.headers["set-cookie"][0].split(";")[0],
      };
    }
    await t.test(
      "registration requires a unique normalized username with a database constraint",
      async () => {
        await api
          .post("/auth/register")
          .csrf()
          .send({
            email: "missing@" + domain,
            password: "test account password",
          })
          .expect(400);
        await api
          .post("/auth/register")
          .csrf()
          .send({
            username: "bad name",
            email: "bad@" + domain,
            password: "test account password",
          })
          .expect(400);
        await api
          .post("/auth/register")
          .csrf()
          .send({
            username: users.reader.username.toUpperCase(),
            email: "duplicate@" + domain,
            password: "test account password",
          })
          .expect(409);
        const results = await Promise.all(
          [1, 2].map((i) =>
            api
              .post("/auth/register")
              .csrf()
              .send({
                username: "race_" + suffix,
                email: `race${i}@${domain}`,
                password: "test account password",
              }),
          ),
        );
        assert.deepEqual(results.map((r) => r.status).sort(), [201, 409]);
        await assert.rejects(
          prisma.user.update({
            where: { id: users.reader.id },
            data: { username: "INVALID NAME" },
          }),
        );
      },
    );
    await t.test(
      "username search is authenticated, bounded, case-insensitive and exposes no email or password",
      async () => {
        await api.get("/users/search?q=lookup").expect(401);
        await api
          .get("/users/search?q=x")
          .set("Cookie", users.owner.cookie)
          .expect(400);
        const result = await api
          .get("/users/search")
          .query({ q: `LOOKUP_${suffix}`, limit: 100 })
          .set("Cookie", users.owner.cookie)
          .expect(200);
        assert.equal(result.body.limit, 20);
        assert.deepEqual(
          result.body.items.map((p) => p.id).sort(),
          [users.reader.id, users.other.id].sort(),
        );
        assert.ok(
          result.body.items.every(
            (p) => Object.keys(p).sort().join() === "id,username",
          ),
        );
        await prisma.user.update({
          where: { id: users.other.id },
          data: { deletedAt: new Date() },
        });
        const hidden = await api
          .get("/users/search")
          .query({ q: `lookup_${suffix}` })
          .set("Cookie", users.owner.cookie)
          .expect(200);
        assert.deepEqual(
          hidden.body.items.map((p) => p.id),
          [users.reader.id],
        );
        await prisma.user.update({
          where: { id: users.other.id },
          data: { deletedAt: null, username: "lookupx" + suffix + "_other" },
        });
        const literal = await api
          .get("/users/search")
          .query({ q: "lookup_" + suffix })
          .set("Cookie", users.owner.cookie)
          .expect(200);
        assert.deepEqual(
          literal.body.items.map((p) => p.id),
          [users.reader.id],
        );
        await prisma.user.update({
          where: { id: users.other.id },
          data: { username: users.other.username },
        });
      },
    );
    document = await upload();
    await t.test(
      "recipient batches are atomic and quota/permissions belong to each recipient",
      async () => {
        const base = `/documents/${document.id}/shares`;
        const batch = (ids) =>
          api
            .post(base)
            .csrf()
            .set("Cookie", users.owner.cookie)
            .send({ userIds: ids, permission: "READ", maxDownloads: 1 });
        await batch([users.owner.id]).expect(400);
        await batch([users.reader.id, randomUUID()]).expect(400);
        assert.equal(
          await prisma.documentShare.count({
            where: { documentId: document.id },
          }),
          0,
        );
        const first = await batch([users.reader.id]).expect(201);
        await batch([users.reader.id, users.other.id]).expect(409);
        assert.equal(
          await prisma.documentShare.count({
            where: { documentId: document.id },
          }),
          1,
        );
        const second = await batch([users.other.id]).expect(201);
        assert.equal(first.body.items[0].userId, users.reader.id);
        for (const person of ["reader", "other"]) {
          const metadata = await api
            .get("/documents/" + document.id)
            .set("Cookie", users[person].cookie)
            .expect(200);
          assert.equal(metadata.body.access, "READ");
          await api
            .get(`/documents/${document.id}/download`)
            .csrf()
            .set("Cookie", users[person].cookie)
            .expect(200);
        }
        await api
          .delete(base + "/" + first.body.items[0].id)
          .csrf()
          .set("Cookie", users.owner.cookie)
          .expect(204);
        await api
          .get("/documents/" + document.id)
          .set("Cookie", users.reader.cookie)
          .expect(404);
        await api
          .get("/documents/" + document.id)
          .set("Cookie", users.other.cookie)
          .expect(200);
        assert.equal(
          (
            await prisma.documentShare.findUnique({
              where: { id: second.body.items[0].id },
            })
          ).downloadCount,
          1,
        );
      },
    );
    await t.test(
      "public link tokens are strong and only their digests are stored or listed",
      async () => {
        const result = await create(document.id, { maxDownloads: 1 }).expect(
          201,
        );
        publicLink = result.body;
        assert.match(publicLink.token, /^[A-Za-z0-9_-]{43}$/);
        assert.equal(publicLink.tokenHash, undefined);
        assert.equal(publicLink.passwordHash, undefined);
        const row = await prisma.publicShareLink.findUnique({
          where: { id: publicLink.id },
        });
        assert.equal(
          row.tokenHash,
          createHash("sha256").update(publicLink.token).digest("hex"),
        );
        assert.equal(Object.hasOwn(row, "token"), false);
        const list = await api
          .get(`/documents/${document.id}/public-links`)
          .set("Cookie", users.owner.cookie)
          .expect(200);
        assert.equal(list.body.items[0].token, undefined);
        assert.equal(list.body.items[0].tokenHash, undefined);
        const outside = await api
          .get("/documents")
          .set("Cookie", users.reader.cookie)
          .expect(200);
        assert.ok(!outside.body.items.some((item) => item.id === document.id));
        await api
          .get(`/documents/${document.id}/public-links`)
          .set("Cookie", users.reader.cookie)
          .expect(404);
        await api
          .patch(`/documents/${document.id}/public-links/${publicLink.id}`)
          .csrf()
          .set("Cookie", users.reader.cookie)
          .send({ maxDownloads: 9 })
          .expect(404);
      },
    );
    await t.test(
      "anonymous resolution consumes no quota; concurrent downloads claim exactly the final slot",
      async () => {
        const metadata = await resolve(publicLink.token).expect(200);
        assert.equal(
          metadata.body.document.originalName,
          document.originalName,
        );
        assert.deepEqual(Object.keys(metadata.body.document).sort(), [
          "id",
          "mimeType",
          "originalName",
          "sizeBytes",
        ]);
        assert.equal(metadata.headers["cache-control"], "no-store");
        assert.equal(
          (
            await prisma.publicShareLink.findUnique({
              where: { id: publicLink.id },
            })
          ).downloadCount,
          0,
        );
        const results = await Promise.all(
          [1, 2, 3, 4].map(() => download(publicLink.token)),
        );
        assert.deepEqual(
          results.map((r) => r.status).sort(),
          [200, 403, 403, 403],
        );
        const success = results.find((r) => r.status === 200);
        assert.equal(success.text, "A securely shared document");
        assert.match(success.headers["content-disposition"], /attachment/);
        assert.equal(success.headers["referrer-policy"], "no-referrer");
        assert.equal(
          (
            await prisma.publicShareLink.findUnique({
              where: { id: publicLink.id },
            })
          ).downloadCount,
          1,
        );
        assert.equal(
          await prisma.auditLog.count({
            where: {
              action: "PUBLIC_LINK_DOWNLOADED",
              metadata: { path: ["publicLinkId"], equals: publicLink.id },
            },
          }),
          1,
        );
      },
    );
    await t.test(
      "passwords are salted hashes and protected metadata/downloads require the password",
      async () => {
        protectedLink = (
          await create(document.id, {
            password: "a separate link password",
            maxDownloads: 2,
          }).expect(201)
        ).body;
        const row = await prisma.publicShareLink.findUnique({
          where: { id: protectedLink.id },
        });
        assert.match(row.passwordHash, /^scrypt\$/);
        assert.notEqual(row.passwordHash, "a separate link password");
        assert.equal(protectedLink.passwordProtected, true);
        const missing = await resolve(protectedLink.token).expect(401);
        assert.equal(missing.body.code, "PUBLIC_PASSWORD_REQUIRED");
        const wrong = await resolve(
          protectedLink.token,
          "wrong password",
        ).expect(401);
        assert.equal(wrong.body.code, "PUBLIC_PASSWORD_INVALID");
        await resolve(protectedLink.token, "a separate link password").expect(
          200,
        );
        await download(protectedLink.token, "a separate link password").expect(
          200,
        );
        assert.equal(
          (
            await prisma.publicShareLink.findUnique({
              where: { id: protectedLink.id },
            })
          ).downloadCount,
          1,
        );
        const updated = await api
          .patch(`/documents/${document.id}/public-links/${protectedLink.id}`)
          .csrf()
          .set("Cookie", users.owner.cookie)
          .send({ maxDownloads: 5 })
          .expect(200);
        assert.equal(updated.body.downloadCount, 1);
        assert.equal(updated.body.passwordProtected, true);
        const removed = await api
          .patch(`/documents/${document.id}/public-links/${protectedLink.id}`)
          .csrf()
          .set("Cookie", users.owner.cookie)
          .send({ password: null })
          .expect(200);
        assert.equal(removed.body.passwordProtected, false);
        await resolve(protectedLink.token).expect(200);
      },
    );
    await t.test(
      "invalid tokens, expired links and revoked links cannot be used",
      async () => {
        await resolve("x".repeat(43)).expect(404);
        const expired = (await create(document.id).expect(201)).body;
        await prisma.publicShareLink.update({
          where: { id: expired.id },
          data: { expiresAt: new Date(Date.now() - 1000) },
        });
        await resolve(expired.token).expect(404);
        const path = `/documents/${document.id}/public-links/${publicLink.id}`;
        await api
          .delete(path)
          .csrf()
          .set("Cookie", users.owner.cookie)
          .expect(204);
        await api
          .delete(path)
          .csrf()
          .set("Cookie", users.owner.cookie)
          .expect(204);
        await resolve(publicLink.token).expect(404);
        await download(publicLink.token).expect(404);
        await api
          .patch(path)
          .csrf()
          .set("Cookie", users.owner.cookie)
          .send({ maxDownloads: null })
          .expect(409);
        await create(document.id, { password: "short" }).expect(400);
        await create(document.id, { permission: "WRITE" }).expect(400);
        await create(document.id, { maxDownloads: 0 }).expect(400);
        await create(document.id, { expiresAt: "2020-01-01T00:00:00Z" }).expect(
          400,
        );
      },
    );
    await t.test(
      "missing files and audit failures never consume public download quota",
      async () => {
        const missing = await upload("missing.txt");
        const link = (await create(missing.id, { maxDownloads: 1 }).expect(201))
          .body;
        const row = await prisma.document.findUnique({
          where: { id: missing.id },
        });
        await unlink(join(folder, row.storageKey));
        await download(link.token).expect(404);
        assert.equal(
          (await prisma.publicShareLink.findUnique({ where: { id: link.id } }))
            .downloadCount,
          0,
        );
        const rollback = (
          await create(document.id, { maxDownloads: 1 }).expect(201)
        ).body;
        await prisma.$executeRawUnsafe(
          `CREATE FUNCTION test_reject_public_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.action::text LIKE 'PUBLIC_LINK_%' THEN RAISE EXCEPTION 'test public audit failure'; END IF; RETURN NEW; END $$`,
        );
        await prisma.$executeRawUnsafe(
          "CREATE TRIGGER test_reject_public_audit BEFORE INSERT ON audit_logs FOR EACH ROW EXECUTE FUNCTION test_reject_public_audit()",
        );
        try {
          await download(rollback.token).expect(500);
          assert.equal(
            (
              await prisma.publicShareLink.findUnique({
                where: { id: rollback.id },
              })
            ).downloadCount,
            0,
          );
          await api
            .delete(`/documents/${document.id}/public-links/${rollback.id}`)
            .csrf()
            .set("Cookie", users.owner.cookie)
            .expect(500);
          assert.equal(
            (
              await prisma.publicShareLink.findUnique({
                where: { id: rollback.id },
              })
            ).revokedAt,
            null,
          );
          const before = await prisma.publicShareLink.count({
            where: { documentId: document.id },
          });
          await create(document.id).expect(500);
          assert.equal(
            await prisma.publicShareLink.count({
              where: { documentId: document.id },
            }),
            before,
          );
        } finally {
          await prisma.$executeRawUnsafe(
            "DROP TRIGGER test_reject_public_audit ON audit_logs",
          );
          await prisma.$executeRawUnsafe(
            "DROP FUNCTION test_reject_public_audit()",
          );
        }
      },
    );
    await t.test(
      "expiry is rechecked after waiting for a document lock",
      async () => {
        const link = (
          await create(document.id, {
            expiresAt: new Date(Date.now() + 500).toISOString(),
          }).expect(201)
        ).body;
        const locked = deferred(),
          release = deferred();
        const holder = prisma.$transaction(async (tx) => {
          await tx.$queryRaw`SELECT id FROM documents WHERE id=${document.id}::uuid FOR UPDATE`;
          locked.resolve();
          await release.promise;
        });
        await locked.promise;
        const pending = download(link.token).then((r) => r);
        await sleep(650);
        release.resolve();
        await holder;
        assert.equal((await pending).status, 404);
        assert.equal(
          (await prisma.publicShareLink.findUnique({ where: { id: link.id } }))
            .downloadCount,
          0,
        );
      },
    );
    await t.test(
      "revocation waits for an admitted public stream and blocks subsequent transfers",
      async () => {
        const link = (
          await create(document.id, { maxDownloads: 2 }).expect(201)
        ).body;
        const { StorageService } = require("../dist/documents/storage.service");
        const storage = app.get(StorageService),
          original = storage.open.bind(storage);
        const row = await prisma.document.findUnique({
          where: { id: document.id },
        });
        const opened = deferred(),
          release = deferred();
        let pending;
        storage.open = async (key) => {
          const handle = await original(key);
          if (key === row.storageKey) {
            opened.resolve();
            await release.promise;
          }
          return handle;
        };
        try {
          pending = download(link.token).then((r) => r);
          await opened.promise;
          let revoked = false;
          const revoke = api
            .delete(`/documents/${document.id}/public-links/${link.id}`)
            .csrf()
            .set("Cookie", users.owner.cookie)
            .then((r) => {
              revoked = true;
              return r;
            });
          await sleep(50);
          assert.equal(revoked, false);
          release.resolve();
          assert.equal((await pending).status, 200);
          assert.equal((await revoke).status, 204);
          await download(link.token).expect(404);
        } finally {
          release.resolve();
          storage.open = original;
          if (pending) await pending;
        }
      },
    );
    await t.test(
      "soft delete revokes public links and audit events contain no tokens, passwords or storage keys",
      async () => {
        await api
          .delete("/documents/" + document.id)
          .csrf()
          .set("Cookie", users.owner.cookie)
          .expect(204);
        assert.equal(
          await prisma.publicShareLink.count({
            where: { documentId: document.id, revokedAt: null },
          }),
          0,
        );
        await resolve(protectedLink.token).expect(404);
        const logs = await prisma.auditLog.findMany({
          where: { documentId: { in: docs } },
        });
        const serialized = JSON.stringify(logs);
        for (const secret of [
          publicLink.token,
          protectedLink.token,
          "a separate link password",
          "scrypt$",
          "tokenHash",
          "passwordHash",
          "storageKey",
        ])
          assert.ok(!serialized.includes(secret), "Audit leaked a secret");
        for (const action of [
          "PUBLIC_LINK_CREATED",
          "PUBLIC_LINK_UPDATED",
          "PUBLIC_LINK_REVOKED",
          "PUBLIC_LINK_ACCESSED",
          "PUBLIC_LINK_DOWNLOADED",
        ])
          assert.ok(
            logs.some((log) => log.action === action),
            action,
          );
      },
    );
    await t.test(
      "public token/password attempts are rate limited and their denials are audited",
      async () => {
        const freshDocument = await upload("limited.txt");
        const link = (
          await create(freshDocument.id, {
            password: "rate limited password",
          }).expect(201)
        ).body;
        let limited = false;
        for (let i = 0; i < 13; i++) {
          const result = await resolve(link.token, "incorrect password");
          if (result.status === 429) {
            limited = true;
            break;
          }
          assert.equal(result.status, 401);
        }
        assert.equal(limited, true);
        assert.ok(
          (await prisma.auditLog.count({
            where: {
              action: "ACCESS_DENIED",
              metadata: { path: ["status"], equals: 429 },
            },
          })) > 0,
        );
      },
    );
  } finally {
    const fixtureUsers = await prisma.user.findMany({
      where: { email: { endsWith: "@" + domain } },
      select: { id: true },
    });
    await cleanupTestData(
      prisma,
      fixtureUsers.map((user) => user.id),
      docs,
    );
    await app.close();
    await prisma.$disconnect();
    assert.ok(folder.startsWith(join(tmpdir(), "public-links-")));
    await rm(folder, { recursive: true, force: true });
  }
});
