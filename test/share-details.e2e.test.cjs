const { test } = require("node:test");
const assert = require("node:assert/strict");
const { randomUUID } = require("node:crypto");
const { mkdtemp, rm } = require("node:fs/promises");
const { tmpdir } = require("node:os");
const { join } = require("node:path");
const request = require("supertest");
require("reflect-metadata");
const { withCsrf } = require("./csrf-client.cjs");
const { configureTest, cleanupTestData } = require("./helpers.cjs");
const prisma = configureTest();
test("owner can retrieve complete share details and public URLs; legacy replacement preserves limits and blocks old tokens", async () => {
  const folder = await mkdtemp(join(tmpdir(), "share-url-details-"));
  process.env.STORAGE_PATH = folder;
  const { createApp } = require("../dist/create-app");
  const {
    PublicLinksService,
  } = require("../dist/public-links/public-links.service");
  const {
    PublicLinkUrlsService,
  } = require("../dist/public-links/public-link-urls.service");
  const app = await createApp();
  app.useLogger(false);
  await app.listen(0, "127.0.0.1");
  const api = withCsrf(request(app.getHttpServer()));
  const domain = randomUUID() + ".details.test";
  const users = [];
  let doc;
  try {
    for (const role of ["owner", "reader"]) {
      const response = await api
        .post("/auth/register")
        .csrf()
        .send({
          username: role + "_" + domain.slice(0, 8),
          email: role + "@" + domain,
          password: "private test account password",
        })
        .expect(201);
      users.push({
        ...response.body,
        cookie: response.headers["set-cookie"][0].split(";")[0],
      });
    }
    const [owner, reader] = users;
    doc = (
      await api
        .post("/documents")
        .csrf()
        .set("Cookie", owner.cookie)
        .attach("file", Buffer.from("public document details"), "details.txt")
        .expect(201)
    ).body;
    const expiry = "2027-06-01T12:34:56.000Z";
    const granted = await api
      .post(`/documents/${doc.id}/shares`)
      .csrf()
      .set("Cookie", owner.cookie)
      .send({
        userIds: [reader.id],
        permission: "READ",
        maxDownloads: 5,
        expiresAt: expiry,
      })
      .expect(201);
    assert.equal(granted.body.items[0].remainingDownloads, 5);
    const created = await api
      .post(`/documents/${doc.id}/public-links`)
      .csrf()
      .set("Cookie", owner.cookie)
      .send({
        maxDownloads: 3,
        expiresAt: expiry,
        password: "public link password",
      })
      .expect(201);
    let current = created.body;
    assert.ok(current.url.endsWith("/share#" + current.token));
    assert.equal(current.remainingDownloads, 3);
    const saved = await prisma.publicShareLink.findUnique({
      where: { id: current.id },
    });
    assert.ok(saved.tokenCiphertext.startsWith("v1."));
    assert.ok(!saved.tokenCiphertext.includes(current.token));
    assert.notEqual(saved.tokenHash, current.token);
    assert.equal(
      app.get(PublicLinkUrlsService).url({ ...saved, id: randomUUID() }),
      null,
    );
    await api
      .get(`/documents/${doc.id}/public-links`)
      .set("Cookie", reader.cookie)
      .expect(404);
    const listed = await api
      .get(`/documents/${doc.id}/public-links`)
      .set("Cookie", owner.cookie)
      .expect(200);
    assert.equal(listed.body.items[0].url, current.url);
    assert.equal(listed.body.items[0].expiresAt, expiry);
    await api
      .post("/public-shares/download")
      .csrf()
      .send({ token: current.token, password: "public link password" })
      .expect(200);
    const overview = await api
      .get("/shares/outgoing")
      .set("Cookie", owner.cookie)
      .expect(200);
    const shared = overview.body.items.find((item) => item.id === doc.id);
    const publicDetail = shared.publicLinks.items[0];
    assert.equal(publicDetail.url, current.url);
    assert.equal(publicDetail.maxDownloads, 3);
    assert.equal(publicDetail.downloadCount, 1);
    assert.equal(publicDetail.remainingDownloads, 2);
    assert.equal(publicDetail.expiresAt, expiry);
    assert.equal(shared.recipients.items[0].maxDownloads, 5);
    assert.equal(shared.recipients.items[0].remainingDownloads, 5);
    assert.equal(shared.recipients.items[0].expiresAt, expiry);
    for (const field of ["tokenHash", "tokenCiphertext", "passwordHash"])
      assert.ok(!JSON.stringify(overview.body).includes(field));
    await prisma.publicShareLink.update({
      where: { id: current.id },
      data: { tokenCiphertext: null },
    });
    const oldCandidate = await prisma.publicShareLink.findUnique({
      where: { id: current.id },
    });
    const legacy = await api
      .get(`/documents/${doc.id}/public-links`)
      .set("Cookie", owner.cookie)
      .expect(200);
    assert.equal(legacy.body.items[0].url, null);
    await api
      .post(`/documents/${doc.id}/public-links/${current.id}/regenerate`)
      .csrf()
      .set("Cookie", reader.cookie)
      .expect(404);
    const replaced = await api
      .post(`/documents/${doc.id}/public-links/${current.id}/regenerate`)
      .csrf()
      .set("Cookie", owner.cookie)
      .expect(201);
    assert.notEqual(replaced.body.url, current.url);
    assert.equal(replaced.body.maxDownloads, 3);
    assert.equal(replaced.body.downloadCount, 1);
    assert.equal(replaced.body.remainingDownloads, 2);
    assert.equal(replaced.body.expiresAt, expiry);
    assert.equal(replaced.body.passwordProtected, true);
    await api
      .post("/public-shares/resolve")
      .csrf()
      .send({ token: current.token, password: "public link password" })
      .expect(404);
    await api
      .post("/public-shares/resolve")
      .csrf()
      .send({ token: replaced.body.token, password: "public link password" })
      .expect(200);
    await assert.rejects(
      prisma.$transaction((tx) =>
        app.get(PublicLinksService).admit(tx, oldCandidate),
      ),
      (error) => error.getStatus() === 404,
    );
    const fresh = await api
      .get(`/documents/${doc.id}/public-links`)
      .set("Cookie", owner.cookie)
      .expect(200);
    assert.equal(fresh.body.items[0].url, replaced.body.url);
    const row = await prisma.publicShareLink.findUnique({
      where: { id: current.id },
    });
    assert.equal(row.passwordHash, saved.passwordHash);
    const audit = await prisma.auditLog.findMany({
      where: { documentId: doc.id },
    });
    for (const value of [
      current.token,
      replaced.body.token,
      "public link password",
      row.tokenCiphertext,
      row.passwordHash,
    ])
      assert.ok(!JSON.stringify(audit).includes(value));
  } finally {
    await cleanupTestData(
      prisma,
      users.map((user) => user.id),
      doc ? [doc.id] : [],
    );
    await app.close();
    await prisma.$disconnect();
    assert.ok(folder.startsWith(join(tmpdir(), "share-url-details-")));
    await rm(folder, { recursive: true, force: true });
  }
});
