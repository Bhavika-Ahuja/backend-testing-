'use strict';

const rateLimit = require('express-rate-limit');
const AppError = require('../utils/AppError');
const {
  RATE_LIMIT_WINDOW_MS,
  RATE_LIMIT_MAX_REQUESTS,
  AUTH_RATE_LIMIT_MAX,
} = require('../config/env');

/** Generic rate-limit handler */
const limitHandler = (req, res, next, options) => {
  next(new AppError(`Too many requests. Please try again after ${Math.ceil(options.windowMs / 60000)} minutes.`, 429));
};

/**
 * General API rate limiter — applied globally.
 * 100 requests per 15 minutes per IP.
 */
const globalLimiter = rateLimit({
  windowMs: RATE_LIMIT_WINDOW_MS,
  max: RATE_LIMIT_MAX_REQUESTS,
  standardHeaders: true,
  legacyHeaders: false,
  handler: limitHandler,
});

/**
 * Strict limiter for sensitive auth endpoints (login, register, forgot-password).
 * 20 requests per 15 minutes per IP.
 */
const authLimiter = rateLimit({
  windowMs: RATE_LIMIT_WINDOW_MS,
  max: AUTH_RATE_LIMIT_MAX,
  standardHeaders: true,
  legacyHeaders: false,
  handler: limitHandler,
});

/**
 * Very strict limiter for password reset — prevent OTP brute-force.
 * 5 requests per 15 minutes per IP.
 */
const strictLimiter = rateLimit({
  windowMs: RATE_LIMIT_WINDOW_MS,
  max: 5,
  standardHeaders: true,
  legacyHeaders: false,
  handler: limitHandler,
});

module.exports = { globalLimiter, authLimiter, strictLimiter };
