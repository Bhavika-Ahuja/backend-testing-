'use strict';

const crypto = require('crypto');
const User = require('../models/User.model');
const AppError = require('../utils/AppError');
const tokenService = require('./token.service');
const emailService = require('./email.service');
const mfaService = require('./mfa.service');
const auditService = require('./audit.service');
const { AUDIT_EVENTS } = require('../utils/constants');
const {
  MAX_LOGIN_ATTEMPTS,
  LOCK_TIME_MINUTES,
  OTP_EXPIRES_MINUTES,
  RESET_TOKEN_EXPIRES_MINUTES,
} = require('../config/env');

// ── Helpers ───────────────────────────────────────────────────────────────────

/** Generate a cryptographically secure 6-digit OTP */
const generateOTP = () =>
  crypto.randomInt(100000, 999999).toString();

/** Generate a secure random hex token */
const generateSecureToken = (bytes = 32) =>
  crypto.randomBytes(bytes).toString('hex');

/** Extract IP and User-Agent from request */
const getReqMeta = (req = {}) => ({
  ip: req.ip || req.socket?.remoteAddress || '',
  userAgent: (typeof req.get === 'function' ? req.get('user-agent') : req.headers?.['user-agent']) || '',
});

// ── Service Methods ───────────────────────────────────────────────────────────

/**
 * Register a new user and send verification email.
 */
const register = async ({ firstName, lastName, email, password }, req) => {
  const meta = getReqMeta(req);

  const existing = await User.findOne({ email });
  if (existing) {
    throw new AppError('An account with this email already exists.', 409);
  }

  const otp = generateOTP();
  const otpExpires = new Date(Date.now() + OTP_EXPIRES_MINUTES * 60 * 1000);

  const user = await User.create({
    firstName,
    lastName,
    email,
    password,
    emailVerificationOTP: otp,
    emailVerificationOTPExpires: otpExpires,
  });

  await emailService.sendVerificationEmail({ email, firstName, otp });

  auditService.record({
    userId: user._id,
    email,
    event: AUDIT_EVENTS.REGISTER,
    success: true,
    ...meta,
  });

  return user;
};

/**
 * Authenticate a user — returns access + refresh tokens.
 * Handles lockout, MFA challenge, and audit logging.
 */
const login = async ({ email, password, mfaCode }, req) => {
  const meta = getReqMeta(req);

  // Fetch user with sensitive fields
  const user = await User.findOne({ email }).select(
    '+password +loginAttempts +lockUntil +mfaEnabled +mfaSecret +isActive +passwordChangedAt'
  );

  const auditFail = (reason, extra = {}) => {
    auditService.record({
      userId: user?._id,
      email,
      event: AUDIT_EVENTS.LOGIN_FAILED,
      success: false,
      ...meta,
      meta: { reason, ...extra },
    });
  };

  if (!user || !user.isActive) {
    auditFail('user_not_found_or_inactive');
    throw new AppError('Invalid email or password.', 401);
  }

  // Check account lock
  if (user.isLocked) {
    auditFail('account_locked');
    throw new AppError(
      `Account is temporarily locked. Please try again after ${LOCK_TIME_MINUTES} minutes.`,
      423
    );
  }

  // Verify password
  const isPasswordValid = await user.comparePassword(password);
  if (!isPasswordValid) {
    await user.incrementLoginAttempts(MAX_LOGIN_ATTEMPTS, LOCK_TIME_MINUTES);

    const freshUser = await User.findById(user._id);
    if (freshUser.isLocked) {
      auditService.record({
        userId: user._id,
        email,
        event: AUDIT_EVENTS.ACCOUNT_LOCKED,
        success: true,
        ...meta,
      });
    }
    auditFail('invalid_password');
    throw new AppError('Invalid email or password.', 401);
  }

  // MFA check
  if (user.mfaEnabled) {
    if (!mfaCode) {
      // Signal to client that MFA is required
      return { mfaRequired: true };
    }
    mfaService.assertValidTOTP(mfaCode, user.mfaSecret);
  }

  // Successful login — reset attempts
  await user.resetLoginAttempts();

  const payload = { userId: user._id.toString(), email: user.email };
  const accessToken = tokenService.signAccessToken(payload);
  const refreshToken = await tokenService.signRefreshToken(payload, meta);

  auditService.record({
    userId: user._id,
    email,
    event: AUDIT_EVENTS.LOGIN_SUCCESS,
    success: true,
    ...meta,
  });

  return { accessToken, refreshToken, user };
};

/**
 * Rotate refresh token — RTR pattern.
 */
const refreshTokens = async (oldRefreshToken, req) => {
  const meta = getReqMeta(req);

  const { decoded, record } = await tokenService.verifyRefreshToken(oldRefreshToken);

  // Revoke old token
  await tokenService.revokeRefreshToken(record.jti);

  const payload = { userId: decoded.sub, email: decoded.email };
  const accessToken = tokenService.signAccessToken(payload);
  const newRefreshToken = await tokenService.signRefreshToken(payload, meta);

  auditService.record({
    userId: decoded.sub,
    email: decoded.email,
    event: AUDIT_EVENTS.TOKEN_REFRESH,
    success: true,
    ...meta,
  });

  return { accessToken, refreshToken: newRefreshToken };
};

/**
 * Logout — revoke the current refresh token.
 */
const logout = async (refreshToken, req) => {
  const meta = getReqMeta(req);
  const { decoded, record } = await tokenService.verifyRefreshToken(refreshToken);
  await tokenService.revokeRefreshToken(record.jti);

  auditService.record({
    userId: decoded.sub,
    email: decoded.email,
    event: AUDIT_EVENTS.LOGOUT,
    success: true,
    ...meta,
  });
};

/**
 * Logout all — revoke every refresh token for this user.
 */
const logoutAll = async (userId, email, req) => {
  const meta = getReqMeta(req);
  await tokenService.revokeAllRefreshTokens(userId);

  auditService.record({
    userId,
    email,
    event: AUDIT_EVENTS.LOGOUT_ALL,
    success: true,
    ...meta,
  });
};

/**
 * Verify email address using OTP.
 */
const verifyEmail = async ({ email, otp }, req) => {
  const meta = getReqMeta(req);

  const user = await User.findOne({ email }).select(
    '+emailVerificationOTP +emailVerificationOTPExpires'
  );

  if (!user) throw new AppError('User not found.', 404);
  if (user.isEmailVerified) throw new AppError('Email is already verified.', 400);

  if (
    !user.emailVerificationOTP ||
    user.emailVerificationOTP !== otp ||
    user.emailVerificationOTPExpires < new Date()
  ) {
    throw new AppError('Invalid or expired OTP.', 400);
  }

  user.isEmailVerified = true;
  user.emailVerificationOTP = undefined;
  user.emailVerificationOTPExpires = undefined;
  await user.save({ validateBeforeSave: false });

  auditService.record({
    userId: user._id,
    email,
    event: AUDIT_EVENTS.EMAIL_VERIFIED,
    success: true,
    ...meta,
  });

  return user;
};

/**
 * Resend email verification OTP.
 */
const resendVerification = async ({ email }, req) => {
  const meta = getReqMeta(req);

  const user = await User.findOne({ email });
  if (!user) throw new AppError('User not found.', 404);
  if (user.isEmailVerified) throw new AppError('Email is already verified.', 400);

  const otp = generateOTP();
  const otpExpires = new Date(Date.now() + OTP_EXPIRES_MINUTES * 60 * 1000);

  await User.findByIdAndUpdate(user._id, {
    emailVerificationOTP: otp,
    emailVerificationOTPExpires: otpExpires,
  });

  await emailService.sendVerificationEmail({ email, firstName: user.firstName, otp });

  auditService.record({
    userId: user._id,
    email,
    event: 'RESEND_VERIFICATION',
    success: true,
    ...meta,
  });
};

/**
 * Initiate forgot password — generate OTP and email it.
 */
const forgotPassword = async ({ email }, req) => {
  const meta = getReqMeta(req);

  const user = await User.findOne({ email });
  // Always return success to prevent user enumeration
  if (!user) {
    auditService.record({
      email,
      event: AUDIT_EVENTS.PASSWORD_RESET_REQUESTED,
      success: false,
      ...meta,
      meta: { reason: 'user_not_found' },
    });
    return;
  }

  const otp = generateOTP();
  const expires = new Date(Date.now() + RESET_TOKEN_EXPIRES_MINUTES * 60 * 1000);

  await User.findByIdAndUpdate(user._id, {
    passwordResetToken: otp,
    passwordResetExpires: expires,
  });

  await emailService.sendPasswordResetEmail({ email, firstName: user.firstName, otp });

  auditService.record({
    userId: user._id,
    email,
    event: AUDIT_EVENTS.PASSWORD_RESET_REQUESTED,
    success: true,
    ...meta,
  });
};

/**
 * Reset password using OTP from email.
 */
const resetPassword = async ({ email, otp, newPassword }, req) => {
  const meta = getReqMeta(req);

  const user = await User.findOne({ email }).select(
    '+passwordResetToken +passwordResetExpires +password +passwordHistory'
  );

  if (
    !user ||
    !user.passwordResetToken ||
    user.passwordResetToken !== otp ||
    user.passwordResetExpires < new Date()
  ) {
    throw new AppError('Invalid or expired password reset OTP.', 400);
  }

  user.password = newPassword;
  user.passwordResetToken = undefined;
  user.passwordResetExpires = undefined;
  await user.save();

  // Revoke all sessions after password reset
  await tokenService.revokeAllRefreshTokens(user._id.toString());

  await emailService.sendPasswordChangedEmail({ email, firstName: user.firstName });

  auditService.record({
    userId: user._id,
    email,
    event: AUDIT_EVENTS.PASSWORD_RESET_SUCCESS,
    success: true,
    ...meta,
  });
};

/**
 * Change password for an authenticated user.
 */
const changePassword = async ({ userId, email, currentPassword, newPassword }, req) => {
  const meta = getReqMeta(req);

  const user = await User.findById(userId).select('+password +passwordHistory');
  if (!user) throw new AppError('User not found.', 404);

  const isValid = await user.comparePassword(currentPassword);
  if (!isValid) throw new AppError('Current password is incorrect.', 400);

  user.password = newPassword;
  await user.save();

  // Revoke all OTHER sessions (keep current session optional — here we revoke all)
  await tokenService.revokeAllRefreshTokens(userId);

  await emailService.sendPasswordChangedEmail({ email, firstName: user.firstName });

  auditService.record({
    userId,
    email,
    event: AUDIT_EVENTS.PASSWORD_CHANGED,
    success: true,
    ...meta,
  });
};

/**
 * Initiate MFA setup — generate TOTP secret and QR code.
 */
const setupMFA = async (userId, req) => {
  const meta = getReqMeta(req);
  const user = await User.findById(userId);
  if (!user) throw new AppError('User not found.', 404);
  if (user.mfaEnabled) throw new AppError('MFA is already enabled.', 400);

  const { secret, otpauthUrl, qrCodeDataUrl } = await mfaService.generateTOTPSecret(user.email);

  // Store temp secret until confirmed
  await User.findByIdAndUpdate(userId, { mfaTempSecret: secret });

  auditService.record({
    userId,
    email: user.email,
    event: AUDIT_EVENTS.MFA_SETUP,
    success: true,
    ...meta,
  });

  return { otpauthUrl, qrCodeDataUrl };
};

/**
 * Verify TOTP code from authenticator app and enable MFA.
 */
const enableMFA = async ({ userId, email, mfaCode }, req) => {
  const meta = getReqMeta(req);

  const user = await User.findById(userId).select('+mfaTempSecret +mfaEnabled');
  if (!user) throw new AppError('User not found.', 404);
  if (user.mfaEnabled) throw new AppError('MFA is already enabled.', 400);
  if (!user.mfaTempSecret) throw new AppError('MFA setup not initiated. Call /mfa/setup first.', 400);

  mfaService.assertValidTOTP(mfaCode, user.mfaTempSecret);

  await User.findByIdAndUpdate(userId, {
    mfaEnabled: true,
    mfaSecret: user.mfaTempSecret,
    mfaTempSecret: undefined,
  });

  auditService.record({
    userId,
    email,
    event: AUDIT_EVENTS.MFA_ENABLED,
    success: true,
    ...meta,
  });
};

/**
 * Disable MFA — requires password confirmation.
 */
const disableMFA = async ({ userId, email, password }, req) => {
  const meta = getReqMeta(req);

  const user = await User.findById(userId).select('+password +mfaEnabled');
  if (!user) throw new AppError('User not found.', 404);
  if (!user.mfaEnabled) throw new AppError('MFA is not enabled.', 400);

  const isValid = await user.comparePassword(password);
  if (!isValid) throw new AppError('Incorrect password.', 401);

  await User.findByIdAndUpdate(userId, {
    mfaEnabled: false,
    mfaSecret: undefined,
    mfaTempSecret: undefined,
  });

  auditService.record({
    userId,
    email,
    event: AUDIT_EVENTS.MFA_DISABLED,
    success: true,
    ...meta,
  });
};

module.exports = {
  register,
  login,
  refreshTokens,
  logout,
  logoutAll,
  verifyEmail,
  resendVerification,
  forgotPassword,
  resetPassword,
  changePassword,
  setupMFA,
  enableMFA,
  disableMFA,
};
