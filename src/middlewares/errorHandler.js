'use strict';

const logger = require('../config/logger');
const { NODE_ENV } = require('../config/env');

/**
 * Central error handling middleware.
 * Handles operational errors (AppError) cleanly and programmer errors safely.
 */
// eslint-disable-next-line no-unused-vars
const errorHandler = (err, req, res, next) => {
  // Default values
  let statusCode = err.statusCode || 500;
  let message = err.message || 'Internal Server Error';
  let errors = err.errors || [];

  // ── Mongoose Validation Error ───────────────────────────────────────────────
  if (err.name === 'ValidationError') {
    statusCode = 422;
    message = 'Validation failed.';
    errors = Object.values(err.errors).map((e) => ({
      field: e.path,
      message: e.message,
    }));
  }

  // ── Mongoose Duplicate Key ──────────────────────────────────────────────────
  if (err.code === 11000) {
    statusCode = 409;
    const field = Object.keys(err.keyValue || {})[0] || 'field';
    message = `An account with this ${field} already exists.`;
    errors = [{ field, message }];
  }

  // ── Mongoose Cast Error (invalid ObjectId) ──────────────────────────────────
  if (err.name === 'CastError') {
    statusCode = 400;
    message = `Invalid value for field: ${err.path}`;
  }

  // ── JWT Errors (caught in service, but safety net) ──────────────────────────
  if (err.name === 'JsonWebTokenError') {
    statusCode = 401;
    message = 'Invalid token.';
  }
  if (err.name === 'TokenExpiredError') {
    statusCode = 401;
    message = 'Token has expired.';
  }

  // ── Log ─────────────────────────────────────────────────────────────────────
  if (statusCode >= 500) {
    logger.error('Unhandled error', {
      message: err.message,
      stack: err.stack,
      url: req.originalUrl,
      method: req.method,
    });
  } else {
    logger.warn('Operational error', {
      statusCode,
      message,
      url: req.originalUrl,
      method: req.method,
    });
  }

  // ── Response ────────────────────────────────────────────────────────────────
  const body = {
    success: false,
    message,
    errors: errors.length ? errors : undefined,
  };

  // Only expose stack trace in development
  if (NODE_ENV === 'development' && !err.isOperational) {
    body.stack = err.stack;
  }

  res.status(statusCode).json(body);
};

module.exports = { errorHandler };
