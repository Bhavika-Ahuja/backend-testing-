'use strict';

const mongoose = require('mongoose');
const { TOKEN_TYPES } = require('../utils/constants');

const tokenSchema = new mongoose.Schema(
  {
    userId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: 'User',
      required: true,
      index: true,
    },
    token: {
      type: String,
      required: true,
    },
    type: {
      type: String,
      enum: Object.values(TOKEN_TYPES),
      required: true,
    },
    /** jti claim — unique ID of the JWT this refresh token belongs to */
    jti: {
      type: String,
      index: true,
    },
    /** Device / user-agent fingerprint for session display */
    userAgent: {
      type: String,
      default: '',
    },
    ip: {
      type: String,
      default: '',
    },
    /** Soft-delete: token invalidated before TTL expiry (logout, rotation) */
    isRevoked: {
      type: Boolean,
      default: false,
    },
    /** Absolute expiry time — used by MongoDB TTL index to auto-purge */
    expiresAt: {
      type: Date,
      required: true,
      index: { expireAfterSeconds: 0 },
    },
  },
  {
    timestamps: { createdAt: true, updatedAt: false },
    versionKey: false,
  }
);

tokenSchema.index({ userId: 1, type: 1, isRevoked: 1 });

module.exports = mongoose.model('Token', tokenSchema);
