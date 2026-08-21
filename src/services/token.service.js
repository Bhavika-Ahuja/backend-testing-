'use strict';

const jwt = require('jsonwebtoken');
const { v4: uuidv4 } = require('uuid');
const Token = require('../models/Token.model');
const AppError = require('../utils/AppError');
const { TOKEN_TYPES } = require('../utils/constants');
const {
  JWT_ACCESS_SECRET,
  JWT_REFRESH_SECRET,
  JWT_ACCESS_EXPIRES_IN,
  JWT_REFRESH_EXPIRES_IN,
} = require('../config/env');

/**
 * Parse a JWT duration string into milliseconds.
 * Supports: '15m', '7d', '1h', '30s'
 */
const parseDurationMs = (str) => {
  const units = { s: 1000, m: 60_000, h: 3_600_000, d: 86_400_000 };
  const match = String(str).match(/^(\d+)([smhd])$/);
  if (!match) return 7 * 86_400_000; // default 7 days
  return parseInt(match[1], 10) * units[match[2]];
};

/**
 * Sign a JWT access token.
 * @param {{ userId: string, email: string }} payload
 * @returns {string} signed JWT
 */
const signAccessToken = (payload) => {
  return jwt.sign(
    { sub: payload.userId, email: payload.email, type: 'access' },
    JWT_ACCESS_SECRET,
    { expiresIn: JWT_ACCESS_EXPIRES_IN, jwtid: uuidv4() }
  );
};

/**
 * Sign a JWT refresh token AND persist it in MongoDB.
 * @param {{ userId: string, email: string }} payload
 * @param {{ ip: string, userAgent: string }} meta
 * @returns {Promise<string>} signed JWT
 */
const signRefreshToken = async (payload, meta = {}) => {
  const jti = uuidv4();
  const expiresMs = parseDurationMs(JWT_REFRESH_EXPIRES_IN);

  const token = jwt.sign(
    { sub: payload.userId, email: payload.email, type: 'refresh', jti },
    JWT_REFRESH_SECRET,
    { expiresIn: JWT_REFRESH_EXPIRES_IN, jwtid: jti }
  );

  await Token.create({
    userId: payload.userId,
    token,
    type: TOKEN_TYPES.REFRESH,
    jti,
    ip: meta.ip || '',
    userAgent: meta.userAgent || '',
    expiresAt: new Date(Date.now() + expiresMs),
  });

  return token;
};

/**
 * Verify and decode an access token.
 * @param {string} token
 * @returns {{ sub: string, email: string, iat: number }}
 */
const verifyAccessToken = (token) => {
  try {
    return jwt.verify(token, JWT_ACCESS_SECRET);
  } catch (err) {
    const message =
      err.name === 'TokenExpiredError'
        ? 'Access token has expired. Please refresh.'
        : 'Invalid access token.';
    throw new AppError(message, 401);
  }
};

/**
 * Verify a refresh token and check it exists in the DB (not revoked).
 * Implements Refresh Token Rotation (RTR): reuse of a consumed token
 * triggers revocation of ALL tokens for that user.
 *
 * @param {string} token
 * @returns {Promise<{ decoded: object, record: object }>}
 */
const verifyRefreshToken = async (token) => {
  let decoded;
  try {
    decoded = jwt.verify(token, JWT_REFRESH_SECRET);
  } catch (err) {
    const message =
      err.name === 'TokenExpiredError'
        ? 'Refresh token has expired. Please log in again.'
        : 'Invalid refresh token.';
    throw new AppError(message, 401);
  }

  const record = await Token.findOne({ jti: decoded.jti, type: TOKEN_TYPES.REFRESH });

  if (!record) {
    throw new AppError('Refresh token not found. Please log in again.', 401);
  }

  // RTR: detect reuse of already-consumed token
  if (record.isRevoked) {
    // Potential token theft — revoke all sessions for this user
    await Token.updateMany(
      { userId: decoded.sub, type: TOKEN_TYPES.REFRESH, isRevoked: false },
      { isRevoked: true }
    );
    throw new AppError(
      'Refresh token reuse detected. All sessions have been invalidated for security.',
      401
    );
  }

  return { decoded, record };
};

/**
 * Revoke a single refresh token by jti.
 * @param {string} jti
 */
const revokeRefreshToken = async (jti) => {
  await Token.updateOne({ jti }, { isRevoked: true });
};

/**
 * Revoke all refresh tokens for a user (logout-all / security incident).
 * @param {string} userId
 */
const revokeAllRefreshTokens = async (userId) => {
  await Token.updateMany(
    { userId, type: TOKEN_TYPES.REFRESH, isRevoked: false },
    { isRevoked: true }
  );
};

/**
 * List all active (non-revoked, non-expired) sessions for a user.
 * @param {string} userId
 */
const getActiveSessions = async (userId) => {
  return Token.find({
    userId,
    type: TOKEN_TYPES.REFRESH,
    isRevoked: false,
    expiresAt: { $gt: new Date() },
  }).select('ip userAgent createdAt expiresAt jti');
};

module.exports = {
  signAccessToken,
  signRefreshToken,
  verifyAccessToken,
  verifyRefreshToken,
  revokeRefreshToken,
  revokeAllRefreshTokens,
  getActiveSessions,
};
