import { createApp } from './app.js';
import { env } from './config/env.js';

const app = createApp();

const server = app.listen(env.PORT, '0.0.0.0', () => {
  console.log(`ScamShield AI backend listening on http://0.0.0.0:${env.PORT} (${env.NODE_ENV})`);
});

// Defensive socket & request timeouts above Render proxy idle windows
server.requestTimeout = 35_000;
server.headersTimeout = 36_000;
server.keepAliveTimeout = 65_000;

let isShuttingDown = false;

function shutdown(signal: string): void {
  if (isShuttingDown) return;
  isShuttingDown = true;

  console.log(`Received ${signal}. Closing HTTP server gracefully...`);
  const forceExitTimer = setTimeout(() => {
    console.error('Forced exit after shutdown grace timeout.');
    process.exit(1);
  }, 10_000);
  forceExitTimer.unref();

  server.close((err) => {
    clearTimeout(forceExitTimer);
    if (err) {
      console.error('Error while closing server:', err);
      process.exit(1);
    }
    process.exit(0);
  });
}

process.on('SIGINT', () => shutdown('SIGINT'));
process.on('SIGTERM', () => shutdown('SIGTERM'));
process.on('unhandledRejection', (reason) => {
  console.error('Unhandled Promise Rejection:', reason instanceof Error ? reason.name : 'UnknownError');
});
