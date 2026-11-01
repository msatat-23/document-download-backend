const { test } = require("node:test");
const assert = require("node:assert/strict");
const { randomUUID } = require("node:crypto");
const request = require("supertest");
require("reflect-metadata");
const { configureTest, cleanupTestData } = require("./helpers.cjs");
const prisma = configureTest();
const { createApp } = require("../dist/create-app");
const { config } = require("../dist/config");
const cookiePairs = (response) =>
  (response.headers["set-cookie"] ?? []).map((x) => x.split(";")[0]);
test("HTTP CSRF bootstrap, origin checks, session rotation and logout", async () => {
  const app = await createApp();
  app.useLogger(false);
  await app.listen(0, "127.0.0.1");
  const api = request(app.getHttpServer());
  const email = randomUUID() + "@csrf.example.test";
  const password = "csrf integration password";
  let id;
  try {
    await api
      .get("/auth/csrf")
      .set("Origin", "https://evil.example.test")
      .expect(403);
    await api.get("/auth/csrf").set("Origin", "null").expect(403);
    await api
      .get("/auth/csrf/")
      .set("Origin", "https://evil.example.test")
      .expect(403);
    await api
      .head("/auth/csrf")
      .set("Origin", "https://evil.example.test")
      .expect(403);
    await api.get("/auth/csrf").set("Sec-Fetch-Site", "cross-site").expect(403);
    const anonymous = await api
      .get("/auth/csrf")
      .set("Origin", config.appOrigin)
      .expect(200);
    assert.equal(anonymous.headers["cache-control"], "no-store");
    const anonCookies = cookiePairs(anonymous);
    for (const token of ["1", anonymous.body.csrfToken.slice(0, -2) + "zz"]) {
      const denied = await api
        .post("/auth/register")
        .set("Cookie", anonCookies)
        .set("X-CSRF-Token", token)
        .send({
          username: "test_" + randomUUID().replaceAll("-", "").slice(0, 20),
          email,
          password,
        })
        .expect(403);
      assert.equal(denied.body.code, "CSRF_INVALID");
    }
    const registered = await api
      .post("/auth/register")
      .set("Cookie", anonCookies)
      .set("X-CSRF-Token", anonymous.body.csrfToken)
      .send({
        username: "test_" + randomUUID().replaceAll("-", "").slice(0, 20),
        email,
        password,
      })
      .expect(201);
    id = registered.body.id;
    const cookies = cookiePairs(registered);
    const rejected = await api
      .post("/auth/logout")
      .set("Cookie", cookies)
      .set("X-CSRF-Token", anonymous.body.csrfToken)
      .expect(403);
    assert.equal(rejected.body.code, "CSRF_INVALID");
    const token = await api
      .get("/auth/csrf")
      .set("Cookie", cookies)
      .expect(200);
    assert.equal(token.headers["set-cookie"], undefined);
    await api
      .post("/auth/logout")
      .set("Cookie", cookies)
      .set("Origin", "https://evil.example.test")
      .set("X-CSRF-Token", token.body.csrfToken)
      .expect(403);
    const login = await api
      .post("/auth/login")
      .set("Cookie", cookies)
      .set("X-CSRF-Token", token.body.csrfToken)
      .send({ email, password })
      .expect(200);
    const newCookies = cookiePairs(login);
    assert.notDeepEqual(cookies, newCookies);
    await api
      .post("/auth/logout")
      .set("Cookie", newCookies)
      .set("X-CSRF-Token", token.body.csrfToken)
      .expect(403);
    const fresh = await api
      .get("/auth/csrf")
      .set("Cookie", newCookies)
      .expect(200);
    const logout = await api
      .post("/auth/logout")
      .set("Cookie", newCookies)
      .set("X-CSRF-Token", fresh.body.csrfToken)
      .expect(204);
    assert.equal(logout.headers["set-cookie"].length, 2);
    await api.get("/auth/me").set("Cookie", newCookies).expect(401);
    await api
      .post("/auth/login")
      .set("Cookie", cookiePairs(logout))
      .set("X-CSRF-Token", fresh.body.csrfToken)
      .send({ email, password })
      .expect(403);
  } finally {
    if (id) await cleanupTestData(prisma, [id]);
    await app.close();
    await prisma.$disconnect();
  }
});
