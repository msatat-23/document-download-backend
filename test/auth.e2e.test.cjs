const { test } = require("node:test");
const assert = require("node:assert/strict");
const { randomUUID } = require("node:crypto");
const request = require("supertest");
const { withCsrf } = require("./csrf-client.cjs");
require("reflect-metadata");
const { configureTest, cleanupTestData } = require("./helpers.cjs");
const prisma = configureTest();
const { createApp } = require("../dist/create-app");
const { config } = require("../dist/config");
const { JwtService } = require("@nestjs/jwt");

test("authentication integration", async (t) => {
  const app = await createApp();
  app.useLogger(false);
  await app.listen(0, "127.0.0.1");
  const api = withCsrf(request(app.getHttpServer()));
  const domain = randomUUID() + ".example.test";
  const email = "user@" + domain;
  const password = "a long test password 123";
  const headers = { "X-CSRF-Protection": "1", Origin: config.appOrigin };
  let cookie, userId;
  try {
    await t.test(
      "Swagger UI, JSON, YAML and assets all require separate Basic credentials",
      async () => {
        for (const path of [
          "/docs",
          "/docs/",
          "/docs-json",
          "/docs-yaml",
          "/docs/swagger-ui-init.js",
          "/docs/swagger-ui.css",
        ]) {
          await api.get(path).expect(401);
        }
        await api.get("/docs").auth("wrong", "wrong").expect(401);
        const docs = await api
          .get("/docs-json")
          .auth(config.swaggerUsername, config.swaggerPassword)
          .expect(200);
        assert.deepEqual(
          Object.keys(docs.body.paths).sort(),
          [
            "/audit-logs",
            "/documents/{documentId}/audit-logs",
            "/auth/csrf",
            "/auth/login",
            "/auth/logout",
            "/auth/me",
            "/auth/register",
            "/documents",
            "/documents/{id}",
            "/documents/{id}/content",
            "/documents/{id}/download",
            "/documents/{documentId}/shares",
            "/documents/{documentId}/shares/{shareId}",
            "/documents/{documentId}/public-links",
            "/documents/{documentId}/public-links/{linkId}",
            "/documents/{documentId}/public-links/{linkId}/regenerate",
            "/public-shares/resolve",
            "/public-shares/download",
            "/shares/outgoing",
            "/users/search",
          ].sort(),
        );
        assert.equal(
          docs.body.components.securitySchemes.cookieAuth.name,
          "access_token",
        );
        await api
          .get("/docs/")
          .auth(config.swaggerUsername, config.swaggerPassword)
          .expect(200);
        await api
          .get("/auth/me")
          .auth(config.swaggerUsername, config.swaggerPassword)
          .expect(401);
      },
    );
    await t.test(
      "unauthenticated routes are denied and mutation requests require CSRF header and trusted origin",
      async () => {
        await api.get("/auth/me").expect(401);
        await api
          .post("/auth/register")
          .send({
            username: "test_" + randomUUID().replaceAll("-", "").slice(0, 20),
            email,
            password,
          })
          .expect(403);
        await api
          .post("/auth/register")
          .set({ ...headers, Origin: "https://evil.example.test" })
          .send({
            username: "test_" + randomUUID().replaceAll("-", "").slice(0, 20),
            email,
            password,
          })
          .expect(403);
        await api
          .post("/auth/register")
          .set({ ...headers, Origin: "null" })
          .send({
            username: "test_" + randomUUID().replaceAll("-", "").slice(0, 20),
            email,
            password,
          })
          .expect(403);
        const preflight = await api
          .options("/auth/login")
          .set({
            Origin: "http://localhost:5173",
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "content-type,x-csrf-token",
          })
          .expect(204);
        assert.equal(
          preflight.headers["access-control-allow-origin"],
          "http://localhost:5173",
        );
        assert.equal(
          preflight.headers["access-control-allow-credentials"],
          "true",
        );
        assert.match(
          preflight.headers["access-control-allow-headers"],
          /X-CSRF-Token/i,
        );
        assert.doesNotMatch(
          preflight.headers["access-control-allow-headers"],
          /X-CSRF-Protection/i,
        );
        const badPreflight = await api.options("/auth/login").set({
          Origin: "https://evil.example.test",
          "Access-Control-Request-Method": "POST",
        });
        assert.equal(
          badPreflight.headers["access-control-allow-origin"],
          undefined,
        );
      },
    );
    await t.test(
      "register normalizes email, hashes password and sends only safe user fields plus HttpOnly cookie",
      async () => {
        const response = await api
          .post("/auth/register")
          .csrf()
          .send({
            username: "test_" + randomUUID().replaceAll("-", "").slice(0, 20),
            email: "  USER@" + domain.toUpperCase() + "  ",
            password,
          })
          .expect(201);
        assert.deepEqual(Object.keys(response.body).sort(), [
          "createdAt",
          "email",
          "id",
          "username",
        ]);
        assert.equal(response.body.email, email);
        userId = response.body.id;
        const setCookie = response.headers["set-cookie"][0];
        cookie = setCookie.split(";")[0];
        assert.match(setCookie, /HttpOnly/);
        assert.match(setCookie, /SameSite=Lax/);
        assert.match(setCookie, /Path=\//);
        assert.match(setCookie, /Max-Age=2592000/);
        const claims = new JwtService({ secret: config.jwtSecret }).verify(
          cookie.slice(cookie.indexOf("=") + 1),
          {
            algorithms: ["HS256"],
            issuer: "document-download",
            audience: "document-download-api",
          },
        );
        assert.equal(claims.exp - claims.iat, 2592000);
        assert.doesNotMatch(setCookie, /; Secure|Domain=/);
        assert.equal(response.headers["cache-control"], "no-store");
        const user = await prisma.user.findUnique({ where: { id: userId } });
        assert.notEqual(user.passwordHash, password);
        assert.match(user.passwordHash, /^scrypt\$/);
        assert.equal(user.tokenVersion, 0);
        const me = await api.get("/auth/me").set("Cookie", cookie).expect(200);
        assert.deepEqual(me.body, response.body);
      },
    );
    await t.test(
      "validation rejects short passwords and unexpected fields; duplicates return 409",
      async () => {
        await api
          .post("/auth/register")
          .csrf()
          .send({
            username: "test_" + randomUUID().replaceAll("-", "").slice(0, 20),
            email: "invalid@" + domain,
            password: "short",
          })
          .expect(400);
        await api
          .post("/auth/register")
          .csrf()
          .send({
            username: "test_" + randomUUID().replaceAll("-", "").slice(0, 20),
            email: "invalid@" + domain,
            password,
            tokenVersion: 999,
          })
          .expect(400);
        await api
          .post("/auth/register")
          .csrf()
          .send({
            username: "test_" + randomUUID().replaceAll("-", "").slice(0, 20),
            email,
            password,
          })
          .expect(409);
        const pair = await Promise.all(
          [1, 2].map(() =>
            api
              .post("/auth/register")
              .csrf()
              .send({
                username:
                  "test_" + randomUUID().replaceAll("-", "").slice(0, 20),
                email: "race@" + domain,
                password,
              }),
          ),
        );
        assert.deepEqual(pair.map((r) => r.status).sort(), [201, 409]);
        assert.equal(
          await prisma.user.count({ where: { email: "race@" + domain } }),
          1,
        );
      },
    );
    await t.test(
      "wrong and unknown credentials fail with the same public message",
      async () => {
        const wrong = await api
          .post("/auth/login")
          .csrf()
          .send({ email, password: "incorrect-password" })
          .expect(401);
        const unknown = await api
          .post("/auth/login")
          .csrf()
          .send({ email: "unknown@" + domain, password: "incorrect-password" })
          .expect(401);
        assert.equal(wrong.body.message, "Invalid email or password");
        assert.equal(unknown.body.message, wrong.body.message);
        assert.equal(wrong.headers["set-cookie"], undefined);
      },
    );
    await t.test(
      "tampered, expired, and wrong-audience tokens are rejected",
      async () => {
        await api
          .get("/auth/me")
          .set("Cookie", "access_token=invalid")
          .expect(401);
        const jwt = new JwtService({ secret: config.jwtSecret });
        for (const options of [
          { expiresIn: -1, audience: "document-download-api" },
          { expiresIn: 900, audience: "wrong" },
        ]) {
          const token = jwt.sign(
            { sub: userId, version: 0 },
            { ...options, issuer: "document-download" },
          );
          await api
            .get("/auth/me")
            .set("Cookie", "access_token=" + token)
            .expect(401);
        }
      },
    );
    await t.test(
      "login works; logout clears cookie and invalidates every existing token",
      async () => {
        const login = await api
          .post("/auth/login")
          .csrf()
          .send({ email, password })
          .expect(200);
        assert.match(login.headers["set-cookie"][0], /Max-Age=2592000/);
        const secondCookie = login.headers["set-cookie"][0].split(";")[0];
        await api.get("/auth/me").set("Cookie", secondCookie).expect(200);
        const logout = await api
          .post("/auth/logout")
          .csrf()
          .set("Cookie", cookie)
          .expect(204);
        assert.match(logout.headers["set-cookie"][0], /access_token=;/);
        assert.match(logout.headers["set-cookie"][0], /HttpOnly.*SameSite=Lax/);
        await api.get("/auth/me").set("Cookie", cookie).expect(401);
        await api.get("/auth/me").set("Cookie", secondCookie).expect(401);
        const fresh = await api
          .post("/auth/login")
          .csrf()
          .send({ email, password })
          .expect(200);
        cookie = fresh.headers["set-cookie"][0].split(";")[0];
        await api.get("/auth/me").set("Cookie", cookie).expect(200);
        const log = await prisma.auditLog.findMany({
          where: { actorId: userId },
        });
        assert.ok(log.some((x) => x.action === "USER_REGISTERED"));
        assert.ok(log.some((x) => x.action === "USER_LOGGED_IN"));
        assert.ok(log.some((x) => x.action === "USER_LOGGED_OUT"));
        assert.ok(log.every((x) => x.metadata === null));
      },
    );
    await t.test(
      "soft-deleted users cannot use a valid cookie or log in",
      async () => {
        await prisma.user.update({
          where: { id: userId },
          data: { deletedAt: new Date() },
        });
        await api.get("/auth/me").set("Cookie", cookie).expect(401);
        await api
          .post("/auth/login")
          .csrf()
          .send({ email, password })
          .expect(401);
      },
    );
    await t.test("repeated login attempts are rate limited", async () => {
      let limited = false;
      for (let i = 0; i < 11; i++) {
        const result = await api
          .post("/auth/login")
          .csrf()
          .send({ email, password: "incorrect-password" });
        assert.ok([401, 429].includes(result.status));
        if (result.status === 429) {
          limited = true;
          break;
        }
      }
      assert.equal(limited, true);
    });
    await t.test(
      "Swagger gate rate limits repeated requests and audits the rejection",
      async () => {
        let limited = false;
        for (let i = 0; i < 61; i++) {
          const result = await api
            .get("/docs-json")
            .auth(config.swaggerUsername, config.swaggerPassword);
          if (result.status === 429) {
            assert.equal(result.headers["retry-after"], "60");
            limited = true;
            break;
          }
          assert.equal(result.status, 200);
        }
        assert.equal(limited, true);
        assert.ok(
          (await prisma.auditLog.count({
            where: {
              action: "ACCESS_DENIED",
              metadata: { path: ["route"], equals: "/docs" },
            },
          })) > 0,
        );
      },
    );
  } finally {
    const users = await prisma.user.findMany({
      where: { email: { endsWith: "@" + domain } },
      select: { id: true },
    });
    const ids = users.map((x) => x.id);
    await cleanupTestData(prisma, ids);
    await app.close();
    await prisma.$disconnect();
  }
});
