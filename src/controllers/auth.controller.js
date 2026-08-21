'use strict';

const authService = require('../services/auth.service');
const tokenService = require('../services/token.service');
const catchAsync = require('../utils/catchAsync');
const { sendSuccess } = require('../utils/constants');

// ── Register ──────────────────────────────────────────────────────────────────

const register = catchAsync(async (req, res) => {
  const user = await authService.register(req.body, req);
  sendSuccess(res, {
    statusCode: 201,
    message: 'Registration successful. Please check your email to verify your account.',
    data: { user },
  });
});

// ── Login ─────────────────────────────────────────────────────────────────────

const login = catchAsync(async (req, res) => {
  const result = await authService.login(req.body, req);

  // MFA required — send challenge response
  if (result.mfaRequired) {
    return sendSuccess(res, {
      statusCode: 200,
      message: 'MFA code required.',
      data: { mfaRequired: true },
    });
  }

  const { accessToken, refreshToken, user } = result;
  sendSuccess(res, {
    statusCode: 200,
    message: 'Login successful.',
    data: { accessToken, refreshToken, user },
  });
});

// ── Refresh Token ─────────────────────────────────────────────────────────────

const refreshToken = catchAsync(async (req, res) => {
  const { refreshToken: oldToken } = req.body;
  const tokens = await authService.refreshTokens(oldToken, req);
  sendSuccess(res, {
    message: 'Tokens refreshed.',
    data: tokens,
  });
});

// ── Logout ────────────────────────────────────────────────────────────────────

const logout = catchAsync(async (req, res) => {
  await authService.logout(req.body.refreshToken, req);
  sendSuccess(res, { message: 'Logged out successfully.' });
});

// ── Logout All ────────────────────────────────────────────────────────────────

const logoutAll = catchAsync(async (req, res) => {
  await authService.logoutAll(req.userId, req.user.email, req);
  sendSuccess(res, { message: 'All sessions have been invalidated.' });
});

// ── Verify Email ──────────────────────────────────────────────────────────────

const verifyEmail = catchAsync(async (req, res) => {
  const user = await authService.verifyEmail(req.body, req);
  sendSuccess(res, {
    message: 'Email verified successfully.',
    data: { user },
  });
});

// ── Resend Verification ───────────────────────────────────────────────────────

const resendVerification = catchAsync(async (req, res) => {
  await authService.resendVerification(req.body, req);
  sendSuccess(res, { message: 'Verification OTP sent. Please check your email.' });
});

// ── Forgot Password ───────────────────────────────────────────────────────────

const forgotPassword = catchAsync(async (req, res) => {
  await authService.forgotPassword(req.body, req);
  // Generic message to prevent user enumeration
  sendSuccess(res, {
    message: 'If an account exists with this email, a reset OTP has been sent.',
  });
});

// ── Reset Password ────────────────────────────────────────────────────────────

const resetPassword = catchAsync(async (req, res) => {
  await authService.resetPassword(req.body, req);
  sendSuccess(res, {
    message: 'Password reset successfully. Please log in with your new password.',
  });
});

// ── Change Password ───────────────────────────────────────────────────────────

const changePassword = catchAsync(async (req, res) => {
  await authService.changePassword(
    {
      userId: req.userId,
      email: req.user.email,
      currentPassword: req.body.currentPassword,
      newPassword: req.body.newPassword,
    },
    req
  );
  sendSuccess(res, { message: 'Password changed successfully. All sessions have been invalidated.' });
});

// ── Me ────────────────────────────────────────────────────────────────────────

const getMe = catchAsync(async (req, res) => {
  sendSuccess(res, {
    message: 'User profile retrieved.',
    data: { user: req.user },
  });
});

// ── Sessions ──────────────────────────────────────────────────────────────────

const getSessions = catchAsync(async (req, res) => {
  const sessions = await tokenService.getActiveSessions(req.userId);
  sendSuccess(res, {
    message: 'Active sessions retrieved.',
    data: { sessions },
  });
});

// ── MFA Setup ─────────────────────────────────────────────────────────────────

const setupMFA = catchAsync(async (req, res) => {
  const data = await authService.setupMFA(req.userId, req);
  sendSuccess(res, {
    message: 'Scan the QR code with your authenticator app, then call /mfa/verify.',
    data,
  });
});

// ── MFA Enable ────────────────────────────────────────────────────────────────

const enableMFA = catchAsync(async (req, res) => {
  await authService.enableMFA(
    { userId: req.userId, email: req.user.email, mfaCode: req.body.mfaCode },
    req
  );
  sendSuccess(res, { message: 'MFA has been enabled on your account.' });
});

// ── MFA Disable ───────────────────────────────────────────────────────────────

const disableMFA = catchAsync(async (req, res) => {
  await authService.disableMFA(
    { userId: req.userId, email: req.user.email, password: req.body.password },
    req
  );
  sendSuccess(res, { message: 'MFA has been disabled on your account.' });
});

module.exports = {
  register,
  login,
  refreshToken,
  logout,
  logoutAll,
  verifyEmail,
  resendVerification,
  forgotPassword,
  resetPassword,
  changePassword,
  getMe,
  getSessions,
  setupMFA,
  enableMFA,
  disableMFA,
};
