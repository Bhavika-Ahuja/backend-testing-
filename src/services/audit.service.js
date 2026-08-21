'use strict';

const AuditLog = require('../models/AuditLog.model');
const logger = require('../config/logger');

/**
 * Record an authentication event asynchronously (fire-and-forget).
 * Never throws — audit failures must not break the auth flow.
 *
 * @param {{
 *   userId?: string,
 *   email?: string,
 *   event: string,
 *   success: boolean,
 *   ip?: string,
 *   userAgent?: string,
 *   meta?: object
 * }} data
 */
const record = (data) => {
  AuditLog.create(data).catch((err) => {
    logger.error('Audit log write failed', { error: err.message, data });
  });
};

module.exports = { record };
