const { test } = require("node:test");
const assert = require("node:assert/strict");
const { randomUUID } = require("node:crypto");
const request = require("supertest");
const { withCsrf } = require("./csrf-client.cjs");
require("reflect-metadata");
const { configureTest, cleanupTestData } = require("./helpers.cjs");
const prisma = configureTest(true);
const { config } = require("../dist/config");
const { createApp } = require("../dist/create-app");

test("production HTTPS configuration supports protected same-origin Swagger and secure cross-site cookies", async () => {
  const app = await createApp();
  app.useLogger(false);
  await app.listen(0, "127.0.0.1");
  const api = withCsrf(request(app.getHttpServer()));
  const email = randomUUID() + "@production.example.test";
  let id;
  try {
    await api.get("/docs-json").expect(401);
    const docs = await api
      .get("/docs-json")
      .auth(config.swaggerUsername, config.swaggerPassword)
      .expect(200);
    assert.equal(
      docs.body.components.securitySchemes.cookieAuth.name,
      "__Host-access_token",
    );
    assert.equal(docs.body.servers[0].url, "/");
    const init = await api
      .get("/docs/swagger-ui-init.js")
      .auth(config.swaggerUsername, config.swaggerPassword)
      .expect(200);
    assert.match(init.text, /X-CSRF-Token/);
    assert.match(init.text, /withCredentials/);
    await api
      .get("/docs/")
      .auth(config.swaggerUsername, config.swaggerPassword)
      .expect(200);
    const response = await api
      .post("/auth/register")
      .csrf()
      .send({
        username: "test_" + randomUUID().replaceAll("-", "").slice(0, 20),
        email,
        password: "production test password",
      })
      .expect(201);
    id = response.body.id;
    const csrfCookie = response.headers["set-cookie"].find((value) =>
      value.startsWith("__Host-csrf_session="),
    );
    assert.match(csrfCookie, /; Secure/);
    assert.match(csrfCookie, /; HttpOnly/);
    assert.match(csrfCookie, /; SameSite=None/);
    assert.doesNotMatch(csrfCookie, /Domain=/);
    const setCookie = response.headers["set-cookie"][0];
    assert.match(setCookie, /^__Host-access_token=/);
    assert.match(setCookie, /; Secure/);
    assert.match(setCookie, /; HttpOnly/);
    assert.match(setCookie, /; SameSite=None/);
    assert.doesNotMatch(setCookie, /Domain=/);
    const cookie = setCookie.split(";")[0];
    const me = await api
      .get("/auth/me")
      .set("Cookie", cookie)
      .set("Origin", "https://app.example.test")
      .expect(200);
    assert.equal(
      me.headers["access-control-allow-origin"],
      "https://app.example.test",
    );
    assert.equal(me.headers["access-control-allow-credentials"], "true");
    await api
      .post("/auth/logout")
      .set({
        "X-CSRF-Protection": "1",
        Origin: "https://evil.example.test",
        Cookie: cookie,
      })
      .expect(403);
    const logout = await api
      .post("/auth/logout")
      .csrf()
      .set({ Origin: "https://app.example.test", Cookie: cookie })
      .expect(204);
    assert.match(logout.headers["set-cookie"][0], /; Secure/);
    assert.match(logout.headers["set-cookie"][0], /; HttpOnly/);
    assert.match(logout.headers["set-cookie"][0], /; SameSite=None/);
    await api.get("/auth/me").set("Cookie", cookie).expect(401);
  } finally {
    if (id) {
      await cleanupTestData(prisma, [id]);
    }
    await app.close();
    await prisma.$disconnect();
  }
});
