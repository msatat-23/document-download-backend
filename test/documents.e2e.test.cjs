const { test } = require("node:test");
const assert = require("node:assert/strict");
const { randomUUID } = require("node:crypto");
const { mkdtemp, readFile, readdir, unlink, rm } = require("node:fs/promises");
const { tmpdir } = require("node:os");
const { join } = require("node:path");
const request = require("supertest");
const { withCsrf } = require("./csrf-client.cjs");
require("reflect-metadata");
const { configureTest, cleanupTestData } = require("./helpers.cjs");
const prisma = configureTest();
const domain = randomUUID() + ".documents.test";
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

function deferred() {
  let resolve;
  const promise = new Promise((r) => (resolve = r));
  return { promise, resolve };
}

test("private document integration", async (t) => {
  const storage = await mkdtemp(join(tmpdir(), "document-download-"));
  process.env.STORAGE_PATH = storage;
  const { createApp } = require("../dist/create-app");
  const app = await createApp();
  app.useLogger(false);
  await app.listen(0, "127.0.0.1");
  const api = withCsrf(request(app.getHttpServer()));
  const users = {};
  let document;
  const content = "Private document content.\n";
  const upload = (cookie, text = content, filename = "notes.txt") =>
    api
      .post("/documents")
      .csrf()
      .set("Cookie", cookie)
      .attach("file", Buffer.from(text), {
        filename,
        contentType: "text/plain",
      });
  const transfer = (cookie, id, kind = "download") =>
    api.get(`/documents/${id}/${kind}`).csrf().set("Cookie", cookie);
  try {
    for (const role of ["owner", "reader", "writer", "outsider"]) {
      const response = await api
        .post("/auth/register")
        .csrf()
        .send({
          username: "test_" + randomUUID().replaceAll("-", "").slice(0, 20),
          email: role + "@" + domain,
          password: "a long document test password",
        })
        .expect(201);
      users[role] = {
        id: response.body.id,
        cookie: response.headers["set-cookie"][0].split(";")[0],
      };
    }
    await t.test(
      "authentication and CSRF run before document access",
      async () => {
        await api
          .post("/documents")
          .csrf()
          .attach("file", Buffer.from(content), "notes.txt")
          .expect(401);
        await api.get("/documents").expect(401);
        await api
          .get("/documents/" + randomUUID() + "/download")
          .csrf()
          .expect(401);
        await api
          .post("/documents")
          .set("Cookie", users.owner.cookie)
          .attach("file", Buffer.from(content), "notes.txt")
          .expect(403);
        assert.equal((await readdir(storage)).length, 0);
      },
    );
    await t.test(
      "upload stores a private file, safe metadata, and an audit event",
      async () => {
        const response = await upload(users.owner.cookie).expect(201);
        document = response.body;
        assert.deepEqual(Object.keys(document).sort(), [
          "access",
          "createdAt",
          "id",
          "mimeType",
          "originalName",
          "ownerId",
          "sizeBytes",
          "updatedAt",
        ]);
        assert.equal(document.ownerId, users.owner.id);
        assert.equal(document.mimeType, "text/plain");
        assert.equal(document.sizeBytes, Buffer.byteLength(content));
        assert.equal(response.headers["cache-control"], "no-store");
        const stored = await prisma.document.findUnique({
          where: { id: document.id },
        });
        assert.equal(
          (await readFile(join(storage, stored.storageKey))).toString(),
          content,
        );
        assert.equal(
          await prisma.auditLog.count({
            where: { documentId: document.id, action: "DOCUMENT_UPLOADED" },
          }),
          1,
        );
        await api.get("/storage/documents/" + stored.storageKey).expect(404);
      },
    );
    await t.test(
      "upload rejects missing, spoofed, unsupported, oversized and unexpected fields without storing files",
      async () => {
        const initial = (await readdir(storage)).length;
        await api
          .post("/documents")
          .csrf()
          .set("Cookie", users.owner.cookie)
          .expect(400);
        await upload(users.owner.cookie, "not a PDF", "fake.pdf").expect(400);
        await upload(users.owner.cookie, "not an executable", "bad.exe").expect(
          400,
        );
        await upload(users.owner.cookie, "", "empty.txt").expect(400);
        await api
          .post("/documents")
          .csrf()
          .set("Cookie", users.owner.cookie)
          .field("ownerId", users.outsider.id)
          .attach("file", Buffer.from(content), "notes.txt")
          .expect(400);
        await api
          .post("/documents")
          .csrf()
          .set("Cookie", users.owner.cookie)
          .attach("file", Buffer.alloc(10 * 1024 * 1024 + 1, 65), "large.txt")
          .expect(413);
        assert.equal((await readdir(storage)).length, initial);
      },
    );
    await t.test(
      "owner reads metadata and streams unlimited previews/downloads; no private path is exposed",
      async () => {
        for (let i = 0; i < 3; i++) {
          const result = await transfer(users.owner.cookie, document.id).expect(
            200,
          );
          assert.equal(result.text, content);
          assert.match(result.headers["content-disposition"], /^attachment;/);
          assert.equal(result.headers["cache-control"], "no-store");
          assert.equal(result.headers["x-content-type-options"], "nosniff");
        }
        const preview = await transfer(
          users.owner.cookie,
          document.id,
          "content",
        ).expect(200);
        assert.equal(preview.text, content);
        assert.match(preview.headers["content-disposition"], /^inline;/);
        assert.match(preview.headers["content-security-policy"], /sandbox/);
        const metadata = await api
          .get("/documents/" + document.id)
          .set("Cookie", users.owner.cookie)
          .expect(200);
        assert.equal(metadata.body.storageKey, undefined);
        await api
          .get("/documents/" + document.id + "/download")
          .set("Cookie", users.owner.cookie)
          .expect(403);
        await api
          .get("/documents/not-a-uuid")
          .set("Cookie", users.owner.cookie)
          .expect(400);
      },
    );
    await t.test(
      "IDOR and pagination: strangers cannot read, modify or delete another user document",
      async () => {
        await api
          .get("/documents/" + document.id)
          .set("Cookie", users.outsider.cookie)
          .expect(404);
        await transfer(users.outsider.cookie, document.id).expect(404);
        const before = (await readdir(storage)).length;
        await api
          .patch("/documents/" + document.id)
          .csrf()
          .set("Cookie", users.outsider.cookie)
          .attach("file", Buffer.from("replacement"), "replacement.txt")
          .expect(404);
        assert.equal((await readdir(storage)).length, before);
        await api
          .delete("/documents/" + document.id)
          .csrf()
          .set("Cookie", users.outsider.cookie)
          .expect(404);
        const owned = await api
          .get("/documents?page=1&limit=1")
          .set("Cookie", users.owner.cookie)
          .expect(200);
        assert.equal(owned.body.items[0].id, document.id);
        assert.equal(owned.body.limit, 1);
        const stranger = await api
          .get("/documents")
          .set("Cookie", users.outsider.cookie)
          .expect(200);
        assert.equal(stranger.body.items.length, 0);
        await api
          .get("/documents?limit=101")
          .set("Cookie", users.owner.cookie)
          .expect(400);
      },
    );
    await t.test(
      "owner can rename and replace content; empty and unsafe updates are rejected",
      async () => {
        await api
          .patch("/documents/" + document.id)
          .csrf()
          .set("Cookie", users.owner.cookie)
          .field("originalName", "../bad.txt")
          .expect(400);
        await api
          .patch("/documents/" + document.id)
          .csrf()
          .set("Cookie", users.owner.cookie)
          .expect(400);
        const renamed = await api
          .patch("/documents/" + document.id)
          .csrf()
          .set("Cookie", users.owner.cookie)
          .field("originalName", "renamed.txt")
          .expect(200);
        assert.equal(renamed.body.originalName, "renamed.txt");
        const before = await prisma.document.findUnique({
          where: { id: document.id },
        });
        const replaced = await api
          .patch("/documents/" + document.id)
          .csrf()
          .set("Cookie", users.owner.cookie)
          .attach("file", Buffer.from("updated content"), "updated.txt")
          .expect(200);
        assert.equal(replaced.body.originalName, "updated.txt");
        const after = await prisma.document.findUnique({
          where: { id: document.id },
        });
        assert.notEqual(after.storageKey, before.storageKey);
        assert.equal(
          (await readFile(join(storage, after.storageKey))).toString(),
          "updated content",
        );
        assert.ok(!(await readdir(storage)).includes(before.storageKey));
        assert.equal(
          (await transfer(users.owner.cookie, document.id).expect(200)).text,
          "updated content",
        );
      },
    );
    await t.test(
      "active READ/WRITE shares work; owner transfers never consume recipient quotas",
      async () => {
        await prisma.documentShare.create({
          data: {
            documentId: document.id,
            userId: users.reader.id,
            permission: "READ",
            maxDownloads: 1,
          },
        });
        await prisma.documentShare.create({
          data: {
            documentId: document.id,
            userId: users.writer.id,
            permission: "WRITE",
            maxDownloads: 1,
          },
        });
        await api
          .get("/documents/" + document.id)
          .set("Cookie", users.reader.cookie)
          .expect(200);
        const list = await api
          .get("/documents")
          .set("Cookie", users.reader.cookie)
          .expect(200);
        assert.equal(list.body.items[0].id, document.id);
        await api
          .patch("/documents/" + document.id)
          .csrf()
          .set("Cookie", users.reader.cookie)
          .field("originalName", "reader.txt")
          .expect(404);
        await api
          .delete("/documents/" + document.id)
          .csrf()
          .set("Cookie", users.writer.cookie)
          .expect(404);
        await prisma.documentShare.update({
          where: {
            documentId_userId: {
              documentId: document.id,
              userId: users.reader.id,
            },
          },
          data: { permission: "WRITE" },
        });
        await api
          .patch("/documents/" + document.id)
          .csrf()
          .set("Cookie", users.writer.cookie)
          .field("originalName", "writer.txt")
          .expect(200);
        await prisma.documentShare.update({
          where: {
            documentId_userId: {
              documentId: document.id,
              userId: users.reader.id,
            },
          },
          data: { permission: "READ" },
        });
        await transfer(users.owner.cookie, document.id).expect(200);
        await transfer(users.owner.cookie, document.id, "content").expect(200);
        assert.equal(
          (
            await prisma.documentShare.findUnique({
              where: {
                documentId_userId: {
                  documentId: document.id,
                  userId: users.reader.id,
                },
              },
            })
          ).downloadCount,
          0,
        );
      },
    );
    await t.test(
      "concurrent shared downloads cannot exceed the final slot; previews cannot bypass it",
      async () => {
        await api
          .head("/documents/" + document.id + "/download")
          .set("Cookie", users.reader.cookie)
          .expect(200);
        const results = await Promise.all(
          ["reader", "reader", "reader", "reader"].map((role) =>
            transfer(users[role].cookie, document.id),
          ),
        );
        assert.deepEqual(
          results.map((x) => x.status).sort(),
          [200, 403, 403, 403],
        );
        const share = await prisma.documentShare.findUnique({
          where: {
            documentId_userId: {
              documentId: document.id,
              userId: users.reader.id,
            },
          },
        });
        assert.equal(share.downloadCount, 1);
        await transfer(users.reader.cookie, document.id, "content").expect(403);
        await api
          .get("/documents/" + document.id)
          .set("Cookie", users.reader.cookie)
          .expect(200);
        await api
          .head("/documents/" + document.id + "/content")
          .set("Cookie", users.reader.cookie)
          .expect(200);
        assert.equal(
          await prisma.auditLog.count({
            where: {
              documentId: document.id,
              actorId: {
                in: [users.reader.id, users.writer.id, users.outsider.id],
              },
              action: "DOCUMENT_DOWNLOADED",
            },
          }),
          1,
        );
        // A preview uses the same counter as a download.
        await prisma.documentShare.update({
          where: { id: share.id },
          data: { downloadCount: 0 },
        });
        await transfer(users.reader.cookie, document.id, "content").expect(200);
        await transfer(users.reader.cookie, document.id).expect(403);
        // Unlimited recipient shares still count their own transfers.
        await prisma.documentShare.update({
          where: {
            documentId_userId: {
              documentId: document.id,
              userId: users.reader.id,
            },
          },
          data: { maxDownloads: null, downloadCount: 0 },
        });
        for (let i = 0; i < 2; i++)
          await transfer(users.reader.cookie, document.id).expect(200);
        assert.equal(
          (
            await prisma.documentShare.findUnique({
              where: {
                documentId_userId: {
                  documentId: document.id,
                  userId: users.reader.id,
                },
              },
            })
          ).downloadCount,
          2,
        );
      },
    );
    await t.test(
      "revoked and expired shares cannot read or modify a document",
      async () => {
        const where = {
          documentId_userId: {
            documentId: document.id,
            userId: users.writer.id,
          },
        };
        await prisma.documentShare.update({
          where,
          data: { revokedAt: new Date() },
        });
        await transfer(users.writer.cookie, document.id).expect(404);
        await prisma.documentShare.update({
          where,
          data: { revokedAt: null, expiresAt: new Date(Date.now() - 1000) },
        });
        await api
          .get("/documents/" + document.id)
          .set("Cookie", users.writer.cookie)
          .expect(404);
        await api
          .patch("/documents/" + document.id)
          .csrf()
          .set("Cookie", users.writer.cookie)
          .field("originalName", "expired.txt")
          .expect(404);
        await prisma.documentShare.update({ where, data: { expiresAt: null } });
      },
    );
    await t.test(
      "expiry is rechecked after waiting for the document lock",
      async () => {
        const where = {
          documentId_userId: {
            documentId: document.id,
            userId: users.writer.id,
          },
        };
        await prisma.documentShare.update({
          where,
          data: { expiresAt: new Date(Date.now() + 300) },
        });
        const locked = deferred(),
          release = deferred();
        const holding = prisma.$transaction(async (tx) => {
          await tx.$queryRaw`SELECT id FROM documents WHERE id=${document.id}::uuid FOR UPDATE`;
          locked.resolve();
          await release.promise;
        });
        await locked.promise;
        const pending = transfer(users.writer.cookie, document.id).then(
          (result) => result,
        );
        await sleep(500);
        release.resolve();
        await holding;
        assert.equal((await pending).status, 404);
        await prisma.documentShare.update({ where, data: { expiresAt: null } });
      },
    );
    await t.test(
      "missing file does not consume a share download or append a successful download audit",
      async () => {
        const missing = (
          await upload(
            users.owner.cookie,
            "missing content",
            "missing.txt",
          ).expect(201)
        ).body;
        const row = await prisma.document.findUnique({
          where: { id: missing.id },
        });
        const share = await prisma.documentShare.create({
          data: {
            documentId: missing.id,
            userId: users.reader.id,
            permission: "READ",
            maxDownloads: 1,
          },
        });
        await unlink(join(storage, row.storageKey));
        await transfer(users.reader.cookie, missing.id).expect(404);
        assert.equal(
          (await prisma.documentShare.findUnique({ where: { id: share.id } }))
            .downloadCount,
          0,
        );
        assert.equal(
          await prisma.auditLog.count({
            where: { documentId: missing.id, action: "DOCUMENT_DOWNLOADED" },
          }),
          0,
        );
      },
    );
    await t.test(
      "database rejects nonpositive caps and negative usage counters",
      async () => {
        const where = {
          documentId_userId: {
            documentId: document.id,
            userId: users.writer.id,
          },
        };
        await assert.rejects(
          prisma.documentShare.update({ where, data: { maxDownloads: 0 } }),
        );
        await assert.rejects(
          prisma.documentShare.update({ where, data: { downloadCount: -1 } }),
        );
      },
    );
    await t.test(
      "audit failures roll back file replacement, deletion and share revocation",
      async () => {
        await prisma.$executeRawUnsafe(
          `CREATE FUNCTION test_reject_document_mutation() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.action IN ('DOCUMENT_UPDATED','DOCUMENT_DELETED') THEN RAISE EXCEPTION 'test audit failure'; END IF; RETURN NEW; END $$`,
        );
        await prisma.$executeRawUnsafe(
          "CREATE TRIGGER test_reject_document_mutation BEFORE INSERT ON audit_logs FOR EACH ROW EXECUTE FUNCTION test_reject_document_mutation()",
        );
        try {
          const before = await prisma.document.findUnique({
            where: { id: document.id },
          });
          const count = (await readdir(storage)).length;
          await api
            .patch("/documents/" + document.id)
            .csrf()
            .set("Cookie", users.owner.cookie)
            .attach("file", Buffer.from("will roll back"), "rollback.txt")
            .expect(500);
          assert.equal(
            (await prisma.document.findUnique({ where: { id: document.id } }))
              .storageKey,
            before.storageKey,
          );
          assert.equal((await readdir(storage)).length, count);
          await api
            .delete("/documents/" + document.id)
            .csrf()
            .set("Cookie", users.owner.cookie)
            .expect(500);
          assert.equal(
            (await prisma.document.findUnique({ where: { id: document.id } }))
              .deletedAt,
            null,
          );
          assert.equal(
            await prisma.documentShare.count({
              where: { documentId: document.id, revokedAt: { not: null } },
            }),
            0,
          );
        } finally {
          await prisma.$executeRawUnsafe(
            "DROP TRIGGER test_reject_document_mutation ON audit_logs",
          );
          await prisma.$executeRawUnsafe(
            "DROP FUNCTION test_reject_document_mutation()",
          );
        }
      },
    );
    await t.test(
      "soft delete atomically revokes active shares and denies all future access",
      async () => {
        const row = await prisma.document.findUnique({
          where: { id: document.id },
        });
        await api
          .delete("/documents/" + document.id)
          .csrf()
          .set("Cookie", users.owner.cookie)
          .expect(204);
        assert.ok(
          (await prisma.document.findUnique({ where: { id: document.id } }))
            .deletedAt,
        );
        assert.equal(
          await prisma.documentShare.count({
            where: { documentId: document.id, revokedAt: { not: null } },
          }),
          2,
        );
        assert.equal(
          await prisma.auditLog.count({
            where: { documentId: document.id, action: "SHARE_REVOKED" },
          }),
          2,
        );
        assert.equal(
          await prisma.auditLog.count({
            where: { documentId: document.id, action: "DOCUMENT_DELETED" },
          }),
          1,
        );
        assert.ok((await readdir(storage)).includes(row.storageKey));
        for (const role of ["owner", "reader", "writer"]) {
          await api
            .get("/documents/" + document.id)
            .set("Cookie", users[role].cookie)
            .expect(404);
          await transfer(users[role].cookie, document.id).expect(404);
          const list = await api
            .get("/documents")
            .set("Cookie", users[role].cookie)
            .expect(200);
          assert.ok(!list.body.items.some((x) => x.id === document.id));
        }
      },
    );
    await t.test(
      "a download admitted before soft deletion finishes; subsequent transfers are denied",
      async () => {
        const race = (
          await upload(users.owner.cookie, "race content", "race.txt").expect(
            201,
          )
        ).body;
        const row = await prisma.document.findUnique({
          where: { id: race.id },
        });
        const share = await prisma.documentShare.create({
          data: {
            documentId: race.id,
            userId: users.reader.id,
            permission: "READ",
            maxDownloads: 1,
          },
        });
        const { StorageService } = require("../dist/documents/storage.service");
        const service = app.get(StorageService);
        const originalOpen = service.open.bind(service);
        const opened = deferred(),
          release = deferred();
        service.open = async (key) => {
          const handle = await originalOpen(key);
          if (key === row.storageKey) {
            opened.resolve();
            await release.promise;
          }
          return handle;
        };
        let pending;
        try {
          pending = transfer(users.reader.cookie, race.id).then(
            (result) => result,
          );
          await opened.promise;
          let deletionFinished = false;
          const deletion = api
            .delete("/documents/" + race.id)
            .csrf()
            .set("Cookie", users.owner.cookie)
            .then((result) => {
              deletionFinished = true;
              return result;
            });
          await sleep(50);
          assert.equal(deletionFinished, false);
          release.resolve();
          assert.equal((await pending).status, 200);
          assert.equal((await deletion).status, 204);
          assert.equal(
            (await prisma.documentShare.findUnique({ where: { id: share.id } }))
              .downloadCount,
            1,
          );
          await transfer(users.reader.cookie, race.id).expect(404);
        } finally {
          release.resolve();
          service.open = originalOpen;
          if (pending) await pending;
        }
      },
    );
    await t.test(
      "real PDF, PNG and DOCX types are detected instead of trusting the supplied MIME",
      async () => {
        const pdf = await api
          .post("/documents")
          .csrf()
          .set("Cookie", users.owner.cookie)
          .attach(
            "file",
            Buffer.from(
              "%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\n%%EOF\n",
            ),
            { filename: "sample.pdf", contentType: "text/html" },
          )
          .expect(201);
        assert.equal(pdf.body.mimeType, "application/pdf");
        const png = Buffer.from(
          "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+jRZkAAAAASUVORK5CYII=",
          "base64",
        );
        const image = await api
          .post("/documents")
          .csrf()
          .set("Cookie", users.owner.cookie)
          .attach("file", png, {
            filename: "pixel.png",
            contentType: "application/octet-stream",
          })
          .expect(201);
        assert.equal(image.body.mimeType, "image/png");
        const docx = Buffer.from(
          "UEsDBBQAAAAIAOtyWF2Rzx8FvQAAACkBAAATAAAAW0NvbnRlbnRfVHlwZXNdLnhtbH2QvQ7CMAyEXyXKiqgLAwNqywCswMALWKlbIpofJebv7XEBMTAw2t/d+eRqdXeDulLKNvhaz4pSr5rq+IiUlRCfa31ijkuAbE7kMBchkhfSheSQZUw9RDRn7AnmZbkAEzyT5ymPGbqpNtThZWC1vcv6fUXsWq3fuvFUrTHGwRpkwTBSaKq9lEq2JXXAxDt0ooJbSC20wVycOIv/MVff/nSdhq6zhr7+MS2mYChn63s3FF/i0PrJpwe8ntE8AVBLAwQUAAAACADrclhdXzOVUpUAAAAHAQAACwAAAF9yZWxzLy5yZWxzjc87DsIwDAbgq0Q+QJ0yMKCmXVi6Ii4QJW5T0TzkhNftycBAEQOjf//6LHfDw6/iRpyXGBS0jYSh70606lKD7JaURW2ErMCVkg6I2TjyOjcxUaibKbLXpY48Y9LmomfCnZR75E8DtqYYrQIebQvi/Ez0jx2naTF0jObqKZQfJ74aVdY8U1Fwj2zRvuOmsoB9h5sX+xdQSwMEFAAAAAgA63JYXUUUooiAAAAAqwAAABEAAAB3b3JkL2RvY3VtZW50LnhtbEXOUQ7CIAwG4KssHGBFH3wgjF3CC0zAjWRQ0jLR2wvzwZevbf6mqZ7fcR9enjhgmsRllGI2uiqH9og+laHFiVWdxFZKVgBsNx8XHjH71LInUlxKG2mFiuQyofXMIa1xh6uUN4hLSKKffKD79Jo71Cnm7rlo6F2XTvPpbxv+n5gvUEsBAhQAFAAAAAgA63JYXZHPHwW9AAAAKQEAABMAAAAAAAAAAAAAAIABAAAAAFtDb250ZW50X1R5cGVzXS54bWxQSwECFAAUAAAACADrclhdXzOVUpUAAAAHAQAACwAAAAAAAAAAAAAAgAHuAAAAX3JlbHMvLnJlbHNQSwECFAAUAAAACADrclhdRRSiiIAAAACrAAAAEQAAAAAAAAAAAAAAgAGsAQAAd29yZC9kb2N1bWVudC54bWxQSwUGAAAAAAMAAwC5AAAAWwIAAAAA",
          "base64",
        );
        const word = await api
          .post("/documents")
          .csrf()
          .set("Cookie", users.owner.cookie)
          .attach("file", docx, {
            filename: "sample.docx",
            contentType: "application/octet-stream",
          })
          .expect(201);
        assert.equal(
          word.body.mimeType,
          "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        );
      },
    );
  } finally {
    const ids = Object.values(users).map((x) => x.id);
    const docs = await prisma.document.findMany({
      where: { ownerId: { in: ids } },
      select: { id: true },
    });
    const docIds = docs.map((x) => x.id);
    await cleanupTestData(prisma, ids, docIds);
    await app.close();
    await prisma.$disconnect();
    await rm(storage, { recursive: true, force: true });
  }
});
