'use strict';

const speakeasy = require('speakeasy');
const QRCode = require('qrcode');
const { MFA_ISSUER } = require('../config/env');
const AppError = require('../utils/AppError');

/**
 * Generate a new TOTP secret and return both the secret and a QR code data URL.
 * @param {string} userEmail
 * @returns {Promise<{ secret: string, otpauthUrl: string, qrCodeDataUrl: string }>}
 */
const generateTOTPSecret = async (userEmail) => {
  const secretObj = speakeasy.generateSecret({
    name: `${MFA_ISSUER} (${userEmail})`,
    issuer: MFA_ISSUER,
    length: 32,
  });

  const qrCodeDataUrl = await QRCode.toDataURL(secretObj.otpauth_url);

  return {
    secret: secretObj.base32,
    otpauthUrl: secretObj.otpauth_url,
    qrCodeDataUrl,
  };
};

/**
 * Verify a TOTP token against a base32 secret.
 * Allows a ±1 step window to handle clock drift.
 *
 * @param {string} token  - 6-digit code from authenticator app
 * @param {string} secret - base32 secret stored for the user
 * @returns {boolean}
 */
const verifyTOTP = (token, secret) => {
  return speakeasy.totp.verify({
    secret,
    encoding: 'base32',
    token,
    window: 1,
  });
};

/**
 * Verify a TOTP code and throw if invalid.
 * @param {string} token
 * @param {string} secret
 */
const assertValidTOTP = (token, secret) => {
  if (!verifyTOTP(token, secret)) {
    throw new AppError('Invalid or expired MFA code.', 401);
  }
};

module.exports = {
  generateTOTPSecret,
  verifyTOTP,
  assertValidTOTP,
};
