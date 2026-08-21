'use strict';

const express = require('express');
const router = express.Router();

const ctrl = require('../controllers/auth.controller');
const { authenticate } = require('../middlewares/authenticate');
const { validate } = require('../middlewares/validate');
const { authLimiter, strictLimiter } = require('../middlewares/rateLimiter');
const {
  registerSchema,
  loginSchema,
  refreshTokenSchema,
  logoutSchema,
  verifyEmailSchema,
  resendVerificationSchema,
  forgotPasswordSchema,
  resetPasswordSchema,
  changePasswordSchema,
  mfaVerifySchema,
  mfaDisableSchema,
} = require('../validators/auth.validators');

// ── Public Routes ─────────────────────────────────────────────────────────────

/** POST /api/v1/auth/register */
router.post('/register', authLimiter, validate(registerSchema), ctrl.register);

/** POST /api/v1/auth/login */
router.post('/login', authLimiter, validate(loginSchema), ctrl.login);

/** POST /api/v1/auth/refresh-token */
router.post('/refresh-token', validate(refreshTokenSchema), ctrl.refreshToken);

/** POST /api/v1/auth/logout */
router.post('/logout', validate(logoutSchema), ctrl.logout);

/** POST /api/v1/auth/verify-email */
router.post('/verify-email', strictLimiter, validate(verifyEmailSchema), ctrl.verifyEmail);

/** POST /api/v1/auth/resend-verification */
router.post(
  '/resend-verification',
  strictLimiter,
  validate(resendVerificationSchema),
  ctrl.resendVerification
);

/** POST /api/v1/auth/forgot-password */
router.post(
  '/forgot-password',
  strictLimiter,
  validate(forgotPasswordSchema),
  ctrl.forgotPassword
);

/** POST /api/v1/auth/reset-password */
router.post(
  '/reset-password',
  strictLimiter,
  validate(resetPasswordSchema),
  ctrl.resetPassword
);

// ── Protected Routes (require valid access token) ─────────────────────────────

/** POST /api/v1/auth/logout-all */
router.post('/logout-all', authenticate, ctrl.logoutAll);

/** POST /api/v1/auth/change-password */
router.post(
  '/change-password',
  authenticate,
  validate(changePasswordSchema),
  ctrl.changePassword
);

/** GET /api/v1/auth/me */
router.get('/me', authenticate, ctrl.getMe);

/** GET /api/v1/auth/sessions */
router.get('/sessions', authenticate, ctrl.getSessions);

/** POST /api/v1/auth/mfa/setup */
router.post('/mfa/setup', authenticate, ctrl.setupMFA);

/** POST /api/v1/auth/mfa/verify */
router.post('/mfa/verify', authenticate, validate(mfaVerifySchema), ctrl.enableMFA);

/** POST /api/v1/auth/mfa/disable */
router.post('/mfa/disable', authenticate, validate(mfaDisableSchema), ctrl.disableMFA);

module.exports = router;
