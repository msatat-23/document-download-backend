const { test } = require("node:test");
const assert = require("node:assert/strict");
const { randomUUID } = require("node:crypto");
const request = require("supertest");
const { mkdtemp, writeFile, rm } = require("node:fs/promises");
const { join } = require("node:path");
const { tmpdir } = require("node:os");
const { withCsrf } = require("./csrf-client.cjs");
require("reflect-metadata");
const { configureTest, cleanupTestData } = require("./helpers.cjs");
const prisma = configureTest();

test("audit history API authorization, pagination and privacy", async t => {
  const folder = await mkdtemp(join(tmpdir(), "audit-check-"));
  process.env.STORAGE_PATH = folder;
  const { createApp } = require("../dist/create-app");
  const app = await createApp();
  app.useLogger(false);
  await app.listen(0, "127.0.0.1");
  const api = withCsrf(request(app.getHttpServer()));
  const users = [], docs = [];
  try {
    for (let i = 0; i < 3; i++) {
      const id = randomUUID();
      const result = await api.post("/auth/register").csrf().send({
        username: "audit_" + id.replaceAll("-", "").slice(0, 20),
        email: id + "@audit.test", password: "test audit password 123"
      }).expect(201);
      users.push({ username: result.body.username, id: result.body.id, cookie: result.headers["set-cookie"][0].split(";")[0] });
    }
    for (const owner of users.slice(0, 2)) {
      const doc = await prisma.document.create({ data: {
        ownerId: owner.id, originalName: "audit.txt", storageKey: randomUUID() + ".txt",
        mimeType: "text/plain", sizeBytes: 10,
      }});
      await writeFile(join(folder, doc.storageKey), "audit test");
      docs.push(doc.id);
    }
    const [owner, reader, outsider] = users;
    await prisma.documentShare.create({ data: { documentId: docs[0], userId: reader.id, permission: "WRITE" } });
    const stamp = new Date();
    const entries = [];
    for (let i = 0; i < 3; i++) entries.push(await prisma.auditLog.create({ data: {
      actorId: reader.id, documentId: docs[0], action: "DOCUMENT_READ", createdAt: stamp,
      metadata: { kind: "metadata", token: "must-not-leak", passwordHash: "must-not-leak", storageKey: "must-not-leak" }
    }}));
    await prisma.auditLog.create({ data: { actorId: outsider.id, documentId: docs[1], action: "DOCUMENT_READ" } });
    await prisma.auditLog.create({ data: { documentId: docs[0], action: "PUBLIC_LINK_ACCESSED", metadata: { audience: "PUBLIC" } } });

    await t.test("requires login on both read routes", async () => {
      await api.get("/audit-logs").expect(401);
      await api.get(`/documents/${docs[0]}/audit-logs`).expect(401);
    });
    await t.test("personal feed only includes the current actor and supports action/document filters", async () => {
      const result = await api.get(`/audit-logs?action=DOCUMENT_READ&documentId=${docs[0]}`).set("Cookie", reader.cookie).expect(200);
      assert.equal(result.body.items.length, 3);
      assert.ok(result.body.items.every(row => row.actorUsername === reader.username && row.documentTitle === "audit.txt"));
      assert.match(result.headers["cache-control"], /no-store/);
      assert.deepEqual(result.body.items[0].metadata, { kind: "metadata" });
      const hidden = await api.get(`/audit-logs?documentId=${docs[1]}`).set("Cookie", reader.cookie).expect(200);
      assert.deepEqual(hidden.body.items, []);
    });
    await t.test("only document owner sees other actors and anonymous events", async () => {
      const result = await api.get(`/documents/${docs[0]}/audit-logs`).set("Cookie", owner.cookie).expect(200);
      assert.ok(result.body.items.some(row => row.actorUsername === reader.username));
      assert.ok(result.body.items.some(row => row.actorUsername === null));
      assert.ok(result.body.items.every(row => row.documentTitle === "audit.txt"));
      await api.get(`/documents/${docs[0]}/audit-logs`).set("Cookie", reader.cookie).expect(404);
      await api.get(`/documents/${docs[0]}/audit-logs`).set("Cookie", outsider.cookie).expect(404);
      await api.get(`/documents/${randomUUID()}/audit-logs`).set("Cookie", owner.cookie).expect(404);
    });
    await t.test("uses real current titles and usernames without exposing IDs or guessed filenames", async () => {
      await prisma.document.update({ where: { id: docs[0] }, data: { originalName: "real renamed contract.txt" } });
      const result = await api.get(`/audit-logs?action=DOCUMENT_READ&documentId=${docs[0]}`).set("Cookie", reader.cookie).expect(200);
      assert.equal(result.body.items[0].documentTitle, "real renamed contract.txt");
      assert.equal(result.body.items[0].actorUsername, reader.username);
      assert.equal(Object.hasOwn(result.body.items[0], "actorId"), false);
      assert.equal(Object.hasOwn(result.body.items[0], "documentId"), false);
      await api.get(`/documents/${docs[1]}/audit-logs`).set("Cookie", outsider.cookie).expect(404);
      const denied = await api.get(`/audit-logs?action=ACCESS_DENIED&documentId=${docs[1]}`).set("Cookie", outsider.cookie).expect(200);
      assert.ok(denied.body.items.length > 0);
      assert.equal(denied.body.items[0].documentTitle, null);
      assert.equal(denied.body.items[0].documentStatus, "HIDDEN");
      const entry = await prisma.auditLog.create({ data: { actorId: owner.id, documentId: docs[0], action: "SHARE_CREATED", metadata: { recipientId: reader.id, shareId: randomUUID(), publicLinkId: randomUUID(), permission: "READ" } } });
      const shares = await api.get(`/audit-logs?action=SHARE_CREATED`).set("Cookie", owner.cookie).expect(200);
      assert.deepEqual(shares.body.items.find(row => row.id === entry.id).metadata, { recipientUsername: reader.username, permission: "READ" });
    });
    await t.test("documentless events are explicitly not applicable and actor is the real actor, not owner", async () => {
      const auth = await api.get("/audit-logs?action=USER_REGISTERED").set("Cookie", reader.cookie).expect(200);
      assert.equal(auth.body.items[0].documentTitle, null);
      assert.equal(auth.body.items[0].documentStatus, "NOT_APPLICABLE");
      assert.equal(auth.body.items[0].actorUsername, reader.username);
      assert.equal(auth.body.items[0].actorStatus, "IDENTIFIED");
      const result = await api.patch(`/documents/${docs[0]}`).csrf().set("Cookie", reader.cookie).field("originalName", "edited by recipient.txt").expect(200);
      const history = await api.get(`/documents/${docs[0]}/audit-logs?action=DOCUMENT_UPDATED`).set("Cookie", owner.cookie).expect(200);
      assert.equal(history.body.items[0].actorUsername, reader.username);
      assert.equal(history.body.items[0].documentTitle, "edited by recipient.txt");
      assert.equal(history.body.items[0].documentStatus, "AVAILABLE");
    });
    await t.test("CSRF rejection retains verified session actor but never trusts a forged cookie", async () => {
      await api.patch(`/documents/${docs[0]}`).set("Cookie", reader.cookie).send({}).expect(403);
      const entry = await prisma.auditLog.findFirst({ where: { documentId: docs[0], action: "ACCESS_DENIED", metadata: { path: ["status"], equals: 403 } }, orderBy: { createdAt: "desc" } });
      assert.equal(entry.actorId, reader.id);
      const before = new Date();
      await api.patch(`/documents/${docs[0]}`).set("Cookie", "access_token=forged").send({ actorId: owner.id }).expect(403);
      const forged = await prisma.auditLog.findFirst({ where: { documentId: docs[0], action: "ACCESS_DENIED", createdAt: { gte: before } }, orderBy: { createdAt: "desc" } });
      assert.equal(forged.actorId, null);
    });
    await t.test("public links record a verified visitor, anonymous visitors stay unattributed, and denied links keep their document", async () => {
      const created = await api.post(`/documents/${docs[0]}/public-links`).csrf().set("Cookie", owner.cookie).send({}).expect(201);
      const token = created.body.token;
      await api.post("/public-shares/resolve").csrf().set("Cookie", reader.cookie).send({ token }).expect(200);
      await api.post("/public-shares/download").csrf().set("Cookie", reader.cookie).send({ token }).expect(200);
      for (const action of ["PUBLIC_LINK_ACCESSED", "PUBLIC_LINK_DOWNLOADED"]) {
        const row = await prisma.auditLog.findFirst({ where: { documentId: docs[0], action, actorId: reader.id } });
        assert.ok(row);
        const response = await api.get(`/documents/${docs[0]}/audit-logs?action=${action}`).set("Cookie", owner.cookie).expect(200);
        assert.equal(response.body.items.find(item => item.id === row.id).actorUsername, reader.username);
      }
      const before = new Date();
      await api.post("/public-shares/resolve").csrf().send({ token }).expect(200);
      const anonymous = await prisma.auditLog.findFirst({ where: { documentId: docs[0], action: "PUBLIC_LINK_ACCESSED", createdAt: { gte: before } }, orderBy: { createdAt: "desc" } });
      assert.equal(anonymous.actorId, null);
      const protectedLink = await api.post(`/documents/${docs[0]}/public-links`).csrf().set("Cookie", owner.cookie).send({ password: "correct test password" }).expect(201);
      await api.post("/public-shares/resolve").csrf().set("Cookie", reader.cookie).send({ token: protectedLink.body.token, password: "incorrect" }).expect(401);
      const denied = await prisma.auditLog.findFirst({ where: { documentId: docs[0], actorId: reader.id, action: "ACCESS_DENIED", metadata: { path: ["route"], equals: "/public-shares/resolve" } }, orderBy: { createdAt: "desc" } });
      assert.ok(denied);
      assert.ok(!JSON.stringify(denied).includes(protectedLink.body.token));
    });
    await t.test("stable ordering and bounded pagination with no duplicate boundary rows", async () => {
      const path = `/documents/${docs[0]}/audit-logs?action=DOCUMENT_READ&limit=2`;
      const first = (await api.get(path).set("Cookie", owner.cookie).expect(200)).body;
      const second = (await api.get(path + "&page=2").set("Cookie", owner.cookie).expect(200)).body;
      assert.equal(first.hasNextPage, true);
      assert.equal(second.hasNextPage, false);
      assert.equal(first.page, 1);
      assert.equal(first.limit, 2);
      const ids = [...first.items, ...second.items].map(row => row.id);
      assert.deepEqual(ids, entries.map(row => row.id).sort().reverse());
      assert.deepEqual((await api.get(path + "&page=99").set("Cookie", owner.cookie).expect(200)).body.items, []);
    });
    await t.test("rejects invalid and unsupported filters", async () => {
      for (const query of ["page=0", "limit=101", "action=NOPE", "documentId=bad", "actorId=" + owner.id, "page=1.5"]) {
        await api.get("/audit-logs?" + query).set("Cookie", owner.cookie).expect(400);
      }
      await api.get("/documents/invalid/audit-logs").set("Cookie", owner.cookie).expect(400);
    });
    await t.test("library visits are not audited, historical library events are hidden, specific opens are audited", async () => {
      const legacy = await prisma.auditLog.create({ data: { actorId: owner.id, action: "DOCUMENTS_LISTED" } });
      await prisma.auditLog.create({ data: { actorId: owner.id, action: "OUTGOING_SHARES_LISTED" } });
      const before = await prisma.auditLog.count({ where: { actorId: owner.id } });
      await api.get("/documents").set("Cookie", owner.cookie).expect(200);
      await api.get("/documents?page=2").set("Cookie", owner.cookie).expect(200);
      await api.get("/shares/outgoing").set("Cookie", owner.cookie).expect(200);
      assert.equal(await prisma.auditLog.count({ where: { actorId: owner.id } }), before);
      const activity = await api.get("/audit-logs?limit=100").set("Cookie", owner.cookie).expect(200);
      assert.ok(activity.body.items.every(row => !["DOCUMENTS_LISTED", "OUTGOING_SHARES_LISTED"].includes(row.action)));
      const filtered = await api.get("/audit-logs?action=DOCUMENTS_LISTED").set("Cookie", owner.cookie).expect(200);
      assert.deepEqual(filtered.body.items, []);
      const overview = await api.get("/audit-logs?action=OUTGOING_SHARES_LISTED").set("Cookie", owner.cookie).expect(200);
      assert.deepEqual(overview.body.items, []);
      assert.ok(await prisma.auditLog.findUnique({ where: { id: legacy.id } }));
      const openedAt = new Date();
      await api.get(`/documents/${docs[0]}`).set("Cookie", owner.cookie).expect(200);
      await api.get(`/documents/${docs[0]}/content`).csrf().set("Cookie", owner.cookie).expect(200);
      const opens = await prisma.auditLog.findMany({ where: { actorId: owner.id, documentId: docs[0], action: "DOCUMENT_READ", createdAt: { gte: openedAt } } });
      assert.equal(opens.length, 2);
      assert.deepEqual(opens.map(row => row.metadata.kind).sort(), ["content", "metadata"]);
      const history = await api.get(`/documents/${docs[0]}/audit-logs?action=DOCUMENT_READ`).set("Cookie", owner.cookie).expect(200);
      for (const row of opens) {
        const item = history.body.items.find(item => item.id === row.id);
        assert.equal(item.actorUsername, owner.username);
        assert.equal(item.documentTitle, "edited by recipient.txt");
      }
    });
    await t.test("owner can read history after soft deletion; reads do not append success events", async () => {
      await prisma.document.update({ where: { id: docs[0] }, data: { deletedAt: new Date() } });
      const before = await prisma.auditLog.count();
      await api.get(`/documents/${docs[0]}/audit-logs`).set("Cookie", owner.cookie).expect(200);
      await api.get("/audit-logs").set("Cookie", owner.cookie).expect(200);
      assert.equal(await prisma.auditLog.count(), before);
    });
    await t.test("no client write routes exist and denied history access is recorded", async () => {
      const before = await prisma.auditLog.count({ where: { actorId: reader.id, action: "ACCESS_DENIED" } });
      await api.get(`/documents/${docs[0]}/audit-logs`).set("Cookie", reader.cookie).expect(404);
      assert.equal(await prisma.auditLog.count({ where: { actorId: reader.id, action: "ACCESS_DENIED" } }), before + 1);
      await api.patch("/audit-logs/" + entries[0].id).csrf().set("Cookie", owner.cookie).send({ action: "USER_LOGGED_IN" }).expect(404);
      assert.equal((await prisma.auditLog.findUnique({ where: { id: entries[0].id } })).action, "DOCUMENT_READ");
    });
  } finally {
    await app.close();
    await cleanupTestData(prisma, users.map(user => user.id), docs);
    await prisma.$disconnect();
    await rm(folder, { recursive: true, force: true });
  }
});

