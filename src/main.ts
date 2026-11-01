import 'reflect-metadata';
import { createApp } from './create-app';
import { config } from './config';

async function bootstrap() {
  const app = await createApp();

  await app.listen(config.port, '0.0.0.0');
}

bootstrap().catch((error: unknown) => {
  console.error(
    error instanceof Error
      ? error.message
      : 'Application startup failed',
  );

  process.exitCode = 1;
});