'use strict';

// Load and validate env vars first — must be before any other imports
const env = require('./src/config/env');

const express = require('express');
const helmet = require('helmet');
const cors = require('cors');

const connectDB = require('./src/config/db');
const logger = require('./src/config/logger');
const { requestLogger } = require('./src/middlewares/requestLogger');
const { globalLimiter } = require('./src/middlewares/rateLimiter');
const { errorHandler } = require('./src/middlewares/errorHandler');
const authRoutes = require('./src/routes/auth.routes');
const AppError = require('./src/utils/AppError');

const app = express();

// ── Security Headers ──────────────────────────────────────────────────────────
app.use(helmet());

// ── CORS ──────────────────────────────────────────────────────────────────────
app.use(
  cors({
    origin: (origin, cb) => {
      // Allow requests with no origin (e.g., server-to-server, Postman)
      if (!origin || env.CORS_ORIGINS.includes(origin)) return cb(null, true);
      cb(new AppError(`CORS: Origin ${origin} is not allowed.`, 403));
    },
    methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
    allowedHeaders: ['Content-Type', 'Authorization'],
    credentials: true,
  })
);

// ── Body Parsers ──────────────────────────────────────────────────────────────
app.use(express.json({ limit: '10kb' }));         // Reject oversized JSON payloads
app.use(express.urlencoded({ extended: false }));

// ── Request Logging ───────────────────────────────────────────────────────────
app.use(requestLogger);

// ── Global Rate Limit ─────────────────────────────────────────────────────────
app.use(globalLimiter);

// ── Trust Proxy (needed behind Nginx / load balancers for correct IP) ─────────
app.set('trust proxy', 1);

// ── Health Check ──────────────────────────────────────────────────────────────
app.get('/api/v1/health', (req, res) => {
  res.status(200).json({
    success: true,
    message: 'Service is healthy',
    data: {
      environment: env.NODE_ENV,
      timestamp: new Date().toISOString(),
      uptime: Math.floor(process.uptime()),
    },
  });
});

// ── API Routes ────────────────────────────────────────────────────────────────
app.use(`/api/${env.API_VERSION}/auth`, authRoutes);

// ── 404 Handler ───────────────────────────────────────────────────────────────
app.all('{*path}', (req, res, next) => {
  next(new AppError(`Route not found: ${req.method} ${req.originalUrl}`, 404));
});

// ── Global Error Handler ──────────────────────────────────────────────────────
app.use(errorHandler);

// ── Bootstrap ─────────────────────────────────────────────────────────────────
const startServer = async () => {
  await connectDB();

  const server = app.listen(env.PORT, () => {
    logger.info(`🚀 Server running on port ${env.PORT} [${env.NODE_ENV}]`);
    logger.info(`📡 API base: http://localhost:${env.PORT}/api/${env.API_VERSION}`);
    logger.info(`❤️  Health:  http://localhost:${env.PORT}/api/${env.API_VERSION}/health`);
  });

  // ── Graceful Shutdown ───────────────────────────────────────────────────────
  const shutdown = (signal) => {
    logger.info(`${signal} received — shutting down gracefully...`);
    server.close(async () => {
      logger.info('HTTP server closed.');
      const mongoose = require('mongoose');
      await mongoose.connection.close();
      logger.info('MongoDB connection closed.');
      process.exit(0);
    });

    // Force shutdown after 10s if graceful close hangs
    setTimeout(() => {
      logger.error('Could not close connections in time. Forcing shutdown.');
      process.exit(1);
    }, 10_000);
  };

  process.on('SIGTERM', () => shutdown('SIGTERM'));
  process.on('SIGINT', () => shutdown('SIGINT'));

  // Unhandled promise rejections
  process.on('unhandledRejection', (err) => {
    logger.error('Unhandled Promise Rejection', { error: err.message, stack: err.stack });
    shutdown('unhandledRejection');
  });
};

startServer();
