const { test } = require("node:test");
const assert = require("node:assert/strict");
const { randomUUID } = require("node:crypto");
const { mkdtemp, rm } = require("node:fs/promises");
const { join } = require("node:path");
const { tmpdir } = require("node:os");
const request = require("supertest");
const { withCsrf } = require("./csrf-client.cjs");
require("reflect-metadata");
const { configureTest, cleanupTestData } = require("./helpers.cjs");
const prisma = configureTest();
const domain = randomUUID() + ".shares.test";
function deferred() {
  let resolve;
  const promise = new Promise((r) => (resolve = r));
  return { promise, resolve };
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

test("share, audit and race-condition integration", async (t) => {
  const folder = await mkdtemp(join(tmpdir(), "document-shares-"));
  process.env.STORAGE_PATH = folder;
  const { createApp } = require("../dist/create-app");
  const app = await createApp();
  app.useLogger(false);
  await app.listen(0, "127.0.0.1");
  const api = withCsrf(request(app.getHttpServer()));
  const users = {};
  let doc, share;
  const create = (id, extras = {}) =>
    api
      .post(`/documents/${id}/shares`)
      .csrf()
      .set("Cookie", users.owner.cookie)
      .send({ permission: "READ", userIds: [users.reader.id], ...extras });
  const download = (id, who = "reader") =>
    api
      .get(`/documents/${id}/download`)
      .csrf()
      .set("Cookie", users[who].cookie);
  const upload = async (name) =>
    (
      await api
        .post("/documents")
        .csrf()
        .set("Cookie", users.owner.cookie)
        .attach("file", Buffer.from("private share contents"), name + ".txt")
        .expect(201)
    ).body;
  try {
    for (const role of ["owner", "reader", "other", "outsider"]) {
      const result = await api
        .post("/auth/register")
        .csrf()
        .send({
          username: "test_" + randomUUID().replaceAll("-", "").slice(0, 20),
          email: role + "@" + domain,
          password: "test share password 123",
        })
        .expect(201);
      users[role] = {
        id: result.body.id,
        cookie: result.headers["set-cookie"][0].split(";")[0],
      };
    }
    doc = await upload("shared");
    await t.test(
      "database timestamp decoding and expiry use UTC consistently",
      async () => {
        const [clock] =
          await prisma.$queryRaw`SELECT clock_timestamp() AS now, EXTRACT(EPOCH FROM clock_timestamp())::double precision AS seconds`;
        assert.ok(Math.abs(clock.now.getTime() - clock.seconds * 1000) < 1000);
      },
    );
    await t.test(
      "simultaneous create requests produce one share and one creation event",
      async () => {
        const results = await Promise.all(
          [1, 2, 3, 4].map(() => create(doc.id, { maxDownloads: 1 })),
        );
        assert.deepEqual(
          results.map((x) => x.status).sort(),
          [201, 409, 409, 409],
        );
        share = results.find((x) => x.status === 201).body.items[0];
        assert.equal(
          await prisma.documentShare.count({ where: { documentId: doc.id } }),
          1,
        );
        assert.equal(
          await prisma.auditLog.count({
            where: { documentId: doc.id, action: "SHARE_CREATED" },
          }),
          1,
        );
        assert.equal(share.downloadCount, 0);
        assert.equal(share.userId, users.reader.id);
        assert.equal(Object.hasOwn(share.recipient, "email"), false);
        await assert.rejects(
          prisma.documentShare.create({
            data: {
              documentId: doc.id,
              userId: users.reader.id,
              permission: "READ",
            },
          }),
          (error) => error.code === "P2002",
        );
        await download(doc.id).expect(200);
        await create(doc.id).expect(409); // Exhausted still means active, not renewable.
        assert.equal(
          (await prisma.documentShare.findUnique({ where: { id: share.id } }))
            .downloadCount,
          1,
        );
      },
    );
    await t.test(
      "only selected recipients discover the share; other and newly registered users remain blocked",
      async () => {
        for (const role of ["reader"]) {
          await api
            .get("/documents/" + doc.id)
            .set("Cookie", users[role].cookie)
            .expect(200);
          const list = await api
            .get("/documents")
            .set("Cookie", users[role].cookie)
            .expect(200);
          assert.ok(list.body.items.some((item) => item.id === doc.id));
          await api
            .patch("/documents/" + doc.id)
            .csrf()
            .set("Cookie", users[role].cookie)
            .field("originalName", "read-only.txt")
            .expect(404);
        }
        for (const role of ["other", "outsider"]) {
          await api
            .get("/documents/" + doc.id)
            .set("Cookie", users[role].cookie)
            .expect(404);
          const list = await api
            .get("/documents")
            .set("Cookie", users[role].cookie)
            .expect(200);
          assert.ok(!list.body.items.some((item) => item.id === doc.id));
        }
        const late = await api
          .post("/auth/register")
          .csrf()
          .send({
            username: "test_" + randomUUID().replaceAll("-", "").slice(0, 20),
            email: "late@" + domain,
            password: "test share password 123",
          })
          .expect(201);
        users.late = {
          id: late.body.id,
          cookie: late.headers["set-cookie"][0].split(";")[0],
        };
        await api
          .get("/documents/" + doc.id)
          .set("Cookie", users.late.cookie)
          .expect(404);
        await api.get("/documents/" + doc.id).expect(401);
        await api.get(`/documents/${doc.id}/download`).csrf().expect(401);
      },
    );
    await t.test(
      "only the owner manages shares; invalid recipients and settings are rejected",
      async () => {
        const path = `/documents/${doc.id}/shares`;
        await api.get(path).expect(401);
        await api.get(path).set("Cookie", users.reader.cookie).expect(404);
        await api
          .post(path)
          .csrf()
          .set("Cookie", users.outsider.cookie)
          .send({ permission: "READ", userIds: [users.reader.id] })
          .expect(404);
        await api
          .delete(path + "/" + share.id)
          .csrf()
          .set("Cookie", users.reader.cookie)
          .expect(404);
        await create(doc.id, { userId: users.reader.id }).expect(400);
        await create(doc.id, { userId: null }).expect(400);
        await create(doc.id, { expiresAt: "2020-01-01T00:00:00Z" }).expect(400);
        await create(doc.id, { maxDownloads: 0 }).expect(400);
        await create(doc.id, { permission: null }).expect(400);
        await create(doc.id, { downloadCount: 0 }).expect(400);
        await prisma.user.update({
          where: { id: users.other.id },
          data: { deletedAt: new Date() },
        });
        await api
          .get("/documents/" + doc.id)
          .set("Cookie", users.other.cookie)
          .expect(401);
        await prisma.user.update({
          where: { id: users.other.id },
          data: { deletedAt: null },
        });
      },
    );
    await t.test(
      "update changes only supplied fields, preserves usage, and applies READ/WRITE permissions",
      async () => {
        const path = `/documents/${doc.id}/shares/${share.id}`;
        await api
          .patch(path)
          .csrf()
          .set("Cookie", users.owner.cookie)
          .send({})
          .expect(400);
        await api
          .patch(path)
          .csrf()
          .set("Cookie", users.owner.cookie)
          .send({ permission: null })
          .expect(400);
        const expiresAt = new Date(Date.now() + 60000).toISOString();
        const result = await api
          .patch(path)
          .csrf()
          .set("Cookie", users.owner.cookie)
          .send({ permission: "WRITE", maxDownloads: 2, expiresAt })
          .expect((result) =>
            assert.equal(result.status, 200, JSON.stringify(result.body)),
          );
        assert.equal(result.body.expiresAt, expiresAt);
        assert.equal(result.body.downloadCount, 1);
        assert.equal(result.body.maxDownloads, 2);
        await api
          .patch("/documents/" + doc.id)
          .csrf()
          .set("Cookie", users.reader.cookie)
          .field("originalName", "written.txt")
          .expect(200);
        await api
          .patch("/documents/" + doc.id)
          .csrf()
          .set("Cookie", users.other.cookie)
          .field("originalName", "written-by-another-user.txt")
          .expect(404);
        await download(doc.id).expect(200);
        await download(doc.id).expect(403);
        const unlimited = await api
          .patch(path)
          .csrf()
          .set("Cookie", users.owner.cookie)
          .send({ expiresAt: null, maxDownloads: null })
          .expect(200);
        assert.equal(unlimited.body.expiresAt, null);
        assert.equal(unlimited.body.maxDownloads, null);
        assert.equal(unlimited.body.downloadCount, 2);
        await download(doc.id).expect(200);
      },
    );
    await t.test(
      "revoke is idempotent, immediately blocks access, and renewal reuses the same record",
      async () => {
        const path = `/documents/${doc.id}/shares/${share.id}`;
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
        assert.equal(
          await prisma.auditLog.count({
            where: { documentId: doc.id, action: "SHARE_REVOKED" },
          }),
          1,
        );
        for (const role of ["reader", "other", "late"]) {
          await api
            .get("/documents/" + doc.id)
            .set("Cookie", users[role].cookie)
            .expect(404);
          await download(doc.id, role).expect(404);
        }
        await api
          .patch(path)
          .csrf()
          .set("Cookie", users.owner.cookie)
          .send({ maxDownloads: 10 })
          .expect(409);
        const renewed = await create(doc.id, { maxDownloads: 1 }).expect(201);
        assert.equal(renewed.body.items[0].id, share.id);
        assert.equal(renewed.body.items[0].downloadCount, 0);
        assert.equal(renewed.body.items[0].revokedAt, null);
        assert.equal(renewed.body.items[0].createdAt, share.createdAt);
        assert.equal(
          await prisma.documentShare.count({ where: { documentId: doc.id } }),
          1,
        );
      },
    );
    await t.test(
      "simultaneous renewal of an expired share permits exactly one renewal",
      async () => {
        await prisma.documentShare.update({
          where: { id: share.id },
          data: { expiresAt: new Date(Date.now() - 1000), downloadCount: 1 },
        });
        const before = await prisma.auditLog.count({
          where: { documentId: doc.id, action: "SHARE_RENEWED" },
        });
        const results = await Promise.all(
          [1, 2].map(() => create(doc.id, { maxDownloads: 1 })),
        );
        assert.deepEqual(results.map((x) => x.status).sort(), [201, 409]);
        assert.equal(
          results.find((x) => x.status === 201).body.items[0].id,
          share.id,
        );
        assert.equal(
          await prisma.auditLog.count({
            where: { documentId: doc.id, action: "SHARE_RENEWED" },
          }),
          before + 1,
        );
      },
    );
    await t.test(
      "share IDs cannot be used with a different document and listing is paginated/audited",
      async () => {
        const otherDoc = await upload("other");
        await api
          .patch(`/documents/${otherDoc.id}/shares/${share.id}`)
          .csrf()
          .set("Cookie", users.owner.cookie)
          .send({ permission: "WRITE" })
          .expect(404);
        await api
          .delete(`/documents/${otherDoc.id}/shares/${share.id}`)
          .csrf()
          .set("Cookie", users.owner.cookie)
          .expect(404);
        const list = await api
          .get(`/documents/${doc.id}/shares?limit=1`)
          .set("Cookie", users.owner.cookie)
          .expect(200);
        assert.equal(list.body.items.length, 1);
        assert.equal(list.body.items[0].id, share.id);
        assert.equal(
          await prisma.auditLog.count({
            where: { documentId: doc.id, action: "SHARES_LISTED" },
          }),
          1,
        );
      },
    );
    await t.test(
      "failed audit insertion rolls back share creation, update and revocation",
      async () => {
        await prisma.$executeRawUnsafe(
          `CREATE FUNCTION test_reject_share_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.action IN ('SHARE_CREATED','SHARE_UPDATED','SHARE_REVOKED') THEN RAISE EXCEPTION 'test share audit failure'; END IF; RETURN NEW; END $$`,
        );
        await prisma.$executeRawUnsafe(
          "CREATE TRIGGER test_reject_share_audit BEFORE INSERT ON audit_logs FOR EACH ROW EXECUTE FUNCTION test_reject_share_audit()",
        );
        try {
          const fresh = await upload("rollback-new-share");
          await create(fresh.id).expect(500);
          assert.equal(
            await prisma.documentShare.count({
              where: { documentId: fresh.id },
            }),
            0,
          );
          await api
            .patch(`/documents/${doc.id}/shares/${share.id}`)
            .csrf()
            .set("Cookie", users.owner.cookie)
            .send({ permission: "WRITE" })
            .expect(500);
          assert.equal(
            (await prisma.documentShare.findUnique({ where: { id: share.id } }))
              .permission,
            "READ",
          );
          await api
            .delete(`/documents/${doc.id}/shares/${share.id}`)
            .csrf()
            .set("Cookie", users.owner.cookie)
            .expect(500);
          assert.equal(
            (await prisma.documentShare.findUnique({ where: { id: share.id } }))
              .revokedAt,
            null,
          );
        } finally {
          await prisma.$executeRawUnsafe(
            "DROP TRIGGER test_reject_share_audit ON audit_logs",
          );
          await prisma.$executeRawUnsafe(
            "DROP FUNCTION test_reject_share_audit()",
          );
        }
      },
    );
    await t.test(
      "a revoke waits for an admitted download; later transfers are denied",
      async () => {
        const race = await upload("revoke-race");
        const created = (await create(race.id, { maxDownloads: 1 }).expect(201))
          .body.items[0];
        const row = await prisma.document.findUnique({
          where: { id: race.id },
        });
        const { StorageService } = require("../dist/documents/storage.service");
        const storage = app.get(StorageService),
          originalOpen = storage.open.bind(storage);
        const opened = deferred(),
          release = deferred();
        let pending;
        storage.open = async (key) => {
          const handle = await originalOpen(key);
          if (key === row.storageKey) {
            opened.resolve();
            await release.promise;
          }
          return handle;
        };
        try {
          pending = download(race.id).then((x) => x);
          await opened.promise;
          let done = false;
          const revoke = api
            .delete(`/documents/${race.id}/shares/${created.id}`)
            .csrf()
            .set("Cookie", users.owner.cookie)
            .then((x) => {
              done = true;
              return x;
            });
          await sleep(50);
          assert.equal(done, false);
          release.resolve();
          assert.equal((await pending).status, 200);
          assert.equal((await revoke).status, 204);
          await download(race.id).expect(404);
        } finally {
          release.resolve();
          storage.open = originalOpen;
          if (pending) await pending;
        }
      },
    );
    await t.test(
      "a revoke committed before a waiting download prevents admission and consumes no slot",
      async () => {
        const race = await upload("revoked-first");
        const created = (await create(race.id, { maxDownloads: 1 }).expect(201))
          .body.items[0];
        const { SharesService } = require("../dist/shares/shares.service");
        const service = app.get(SharesService),
          originalNow = service.now.bind(service);
        const reached = deferred(),
          release = deferred();
        let pending;
        service.now = async (tx) => {
          reached.resolve();
          await release.promise;
          return originalNow(tx);
        };
        try {
          pending = api
            .delete(`/documents/${race.id}/shares/${created.id}`)
            .csrf()
            .set("Cookie", users.owner.cookie)
            .then((x) => x);
          await reached.promise;
          const waiting = download(race.id).then((x) => x);
          await sleep(50);
          release.resolve();
          assert.equal((await pending).status, 204);
          assert.equal((await waiting).status, 404);
          assert.equal(
            (
              await prisma.documentShare.findUnique({
                where: { id: created.id },
              })
            ).downloadCount,
            0,
          );
        } finally {
          release.resolve();
          service.now = originalNow;
          if (pending) await pending;
        }
      },
    );
    await t.test(
      "expiry is validated using fresh database time after a lock wait",
      async () => {
        const race = await upload("expired-on-wait");
        const locked = deferred(),
          release = deferred();
        const holder = prisma.$transaction(async (tx) => {
          await tx.$queryRaw`SELECT id FROM documents WHERE id=${race.id}::uuid FOR UPDATE`;
          locked.resolve();
          await release.promise;
        });
        await locked.promise;
        const pending = create(race.id, {
          expiresAt: new Date(Date.now() + 250).toISOString(),
        }).then((x) => x);
        await sleep(450);
        release.resolve();
        await holder;
        assert.equal((await pending).status, 400);
        assert.equal(
          await prisma.documentShare.count({ where: { documentId: race.id } }),
          0,
        );
      },
    );
    await t.test("soft-deleted documents cannot be shared", async () => {
      const gone = await upload("gone");
      await api
        .delete("/documents/" + gone.id)
        .csrf()
        .set("Cookie", users.owner.cookie)
        .expect(204);
      await create(gone.id).expect(404);
    });
    await t.test(
      "audit entries cannot be updated, deleted, bulk-deleted or truncated, even through raw SQL",
      async () => {
        const entry = await prisma.auditLog.findFirst({
          where: { actorId: users.owner.id },
        });
        await assert.rejects(
          prisma.auditLog.update({
            where: { id: entry.id },
            data: { metadata: { reason: "tampered" } },
          }),
          /append-only/,
        );
        await assert.rejects(
          prisma.auditLog.delete({ where: { id: entry.id } }),
          /append-only/,
        );
        await assert.rejects(
          prisma.auditLog.deleteMany({ where: { id: entry.id } }),
          /append-only/,
        );
        await assert.rejects(
          prisma.$executeRawUnsafe("TRUNCATE audit_logs"),
          /append-only/,
        );
        assert.deepEqual(
          await prisma.auditLog.findUnique({ where: { id: entry.id } }),
          entry,
        );
      },
    );
    await t.test(
      "sensitive successful routes and denied requests are audited without secrets",
      async () => {
        await api
          .get("/documents")
          .set("Cookie", users.owner.cookie)
          .expect(200);
        await api
          .get("/documents/" + doc.id)
          .set("Cookie", users.owner.cookie)
          .expect(200);
        await api
          .get(`/documents/${doc.id}/content`)
          .csrf()
          .set("Cookie", users.owner.cookie)
          .expect(200);
        await download(doc.id, "owner").expect(200);
        await api
          .post("/auth/login")
          .csrf()
          .send({
            email: "outsider@" + domain,
            password: "test share password 123",
          })
          .expect(200);
        await api
          .post("/auth/logout")
          .csrf()
          .set("Cookie", users.outsider.cookie)
          .expect(204);
        const logs = await prisma.auditLog.findMany({
          where: { actorId: { in: Object.values(users).map((x) => x.id) } },
        });
        const actions = new Set(logs.map((x) => x.action));
        for (const action of [
          "USER_REGISTERED",
          "USER_LOGGED_IN",
          "USER_LOGGED_OUT",
          "DOCUMENT_UPLOADED",
          "DOCUMENT_UPDATED",
          "DOCUMENT_DELETED",
          "DOCUMENT_READ",
          "DOCUMENT_DOWNLOADED",
          "SHARES_LISTED",
          "SHARE_CREATED",
          "SHARE_RENEWED",
          "SHARE_UPDATED",
          "SHARE_REVOKED",
          "ACCESS_DENIED",
        ])
          assert.ok(actions.has(action), "Missing " + action);
        const serialized = JSON.stringify(logs);
        assert.doesNotMatch(
          serialized,
          /test share password|scrypt\$|access_token|storage_key|password_hash/,
        );
        const denied = logs.filter((x) => x.action === "ACCESS_DENIED");
        assert.ok(denied.length > 0);
        assert.ok(
          denied.every((x) =>
            [400, 401, 403, 404, 409, 413, 429].includes(x.metadata.status),
          ),
        );
      },
    );
    await t.test(
      "share creation is rate limited and the rejection is audited",
      async () => {
        let limited = false;
        for (let i = 0; i < 31; i++) {
          const result = await create(doc.id);
          if (result.status === 429) {
            limited = true;
            break;
          }
          assert.equal(result.status, 409);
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
    const ids = Object.values(users).map((x) => x.id);
    const docs = await prisma.document.findMany({
      where: { ownerId: { in: ids } },
      select: { id: true },
    });
    await cleanupTestData(
      prisma,
      ids,
      docs.map((x) => x.id),
    );
    await app.close();
    await prisma.$disconnect();
    assert.ok(folder.startsWith(join(tmpdir(), "document-shares-")));
    await rm(folder, { recursive: true, force: true });
  }
});
