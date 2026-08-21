'use strict';

/** Standard API response envelope builder */
const sendSuccess = (res, { statusCode = 200, message = 'Success', data = {} } = {}) => {
  return res.status(statusCode).json({
    success: true,
    message,
    data,
  });
};

/** Token types stored in the Token collection */
const TOKEN_TYPES = Object.freeze({
  REFRESH: 'refresh',
  EMAIL_VERIFY: 'email_verify',
  PASSWORD_RESET: 'password_reset',
});

/** Audit event names */
const AUDIT_EVENTS = Object.freeze({
  REGISTER: 'REGISTER',
  LOGIN_SUCCESS: 'LOGIN_SUCCESS',
  LOGIN_FAILED: 'LOGIN_FAILED',
  LOGOUT: 'LOGOUT',
  LOGOUT_ALL: 'LOGOUT_ALL',
  TOKEN_REFRESH: 'TOKEN_REFRESH',
  EMAIL_VERIFIED: 'EMAIL_VERIFIED',
  PASSWORD_CHANGED: 'PASSWORD_CHANGED',
  PASSWORD_RESET_REQUESTED: 'PASSWORD_RESET_REQUESTED',
  PASSWORD_RESET_SUCCESS: 'PASSWORD_RESET_SUCCESS',
  MFA_SETUP: 'MFA_SETUP',
  MFA_ENABLED: 'MFA_ENABLED',
  MFA_DISABLED: 'MFA_DISABLED',
  ACCOUNT_LOCKED: 'ACCOUNT_LOCKED',
});

/** Common password list — extremely short for demonstration; expand in production */
const COMMON_PASSWORDS = new Set([
  'password', 'password1', '123456789', '12345678', 'qwerty123',
  'iloveyou', 'admin123', 'letmein1', 'welcome1', 'monkey123',
]);

module.exports = {
  sendSuccess,
  TOKEN_TYPES,
  AUDIT_EVENTS,
  COMMON_PASSWORDS,
};
