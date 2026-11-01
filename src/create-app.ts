import { ValidationPipe } from "@nestjs/common";
import { NestFactory } from "@nestjs/core";
import { NestExpressApplication } from "@nestjs/platform-express";
import { DocumentBuilder, SwaggerModule } from "@nestjs/swagger";
import cookieParser from "cookie-parser";
import basicAuth from "express-basic-auth";
import helmet from "helmet";
import { ThrottlerStorage } from "@nestjs/throttler";
import type { NextFunction, Request, Response } from "express";
import { AuditService } from "./audit/audit.service";
import { AppModule } from "./app.module";
import { config } from "./config";

export async function createApp() {
  const app = await NestFactory.create<NestExpressApplication>(AppModule, {
    bufferLogs: true,
  });
  app.enableShutdownHooks();
  app.set("trust proxy", config.trustProxy);
  app.use(
    helmet({
      contentSecurityPolicy: {
        directives: {
          // Swagger's generated initializer uses an inline script; script sources remain same-origin.
          scriptSrc: ["'self'", "'unsafe-inline'"],
          upgradeInsecureRequests: config.secure ? [] : null,
        },
      },
      strictTransportSecurity: config.secure ? { maxAge: 31536000 } : false,
    }),
  );
  app.use(cookieParser());
  app.use(
    ["/auth", "/documents", "/users", "/public-shares", "/shares", "/audit-logs"],
    (
      _request: unknown,
      response: { setHeader(name: string, value: string): void },
      next: () => void,
    ) => {
      response.setHeader("Cache-Control", "no-store");
      next();
    },
  );
  app.enableCors({
    origin: (origin, callback) =>
      callback(null, !origin || config.allowedOrigins.includes(origin)),
    credentials: true,
    exposedHeaders: ["Content-Disposition"],
    methods: ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allowedHeaders: ["Content-Type", "X-CSRF-Token"],
  });
  app.useGlobalPipes(
    new ValidationPipe({
      transform: true,
      whitelist: true,
      forbidNonWhitelisted: true,
    }),
  );

  // Protect UI assets and both raw OpenAPI formats; API auth remains cookie-based.
  const audit = app.get(AuditService);
  const limiter = app.get<ThrottlerStorage>(ThrottlerStorage);
  app.use(
    ["/docs", "/docs-json", "/docs-yaml"],
    async (request: Request, response: Response, next: NextFunction) => {
      try {
        const result = await limiter.increment(
          `swagger:${request.ip}`,
          60000,
          60,
          60000,
          "swagger",
        );
        if (result.isBlocked) {
          await audit.denied(request, 429, "/docs");
          response.setHeader("Retry-After", "60");
          response.status(429).json({
            statusCode: 429,
            message: "Too many documentation requests",
          });
          return;
        }
        next();
      } catch (error) {
        next(error);
      }
    },
    basicAuth({
      users: { [config.swaggerUsername]: config.swaggerPassword },
      challenge: true,
      realm: "API documentation",
      unauthorizedResponse: (request: Request) => {
        void audit.denied(request, 401, "/docs");
        return "Unauthorized";
      },
    }),
  );
  const document = SwaggerModule.createDocument(
    app,
    new DocumentBuilder()
      .setTitle("Document Download API")
      .setDescription(
        "Execute register or login to set the HttpOnly cookie, then use the private document routes. Swagger adds the CSRF header automatically. Logout signs out all devices.",
      )
      .setVersion("0.6.0")
      .addServer("/")
      .addCookieAuth(
        config.cookieName,
        { type: "apiKey", in: "cookie" },
        "cookieAuth",
      )
      .build(),
  );
  SwaggerModule.setup("docs", app, document, {
    swaggerOptions: {
      withCredentials: true,
      requestInterceptor: async (request: {
        url: string;
        method: string;
        headers: Record<string, string>;
        credentials?: string;
      }) => {
        request.credentials = "include";
        const url = new URL(request.url, window.location.origin);
        if (
          !["GET", "HEAD", "OPTIONS"].includes(request.method.toUpperCase()) ||
          /\/(content|download)$/.test(url.pathname)
        ) {
          const response = await fetch(new URL("/auth/csrf", url.origin), {
            credentials: "include",
            cache: "no-store",
          });
          if (!response.ok) throw new Error("Unable to obtain CSRF token");
          const data = (await response.json()) as { csrfToken: string };
          request.headers["X-CSRF-Token"] = data.csrfToken;
        }
        return request;
      },
    },
  });
  return app;
}
