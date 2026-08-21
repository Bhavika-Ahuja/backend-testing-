'use strict';

const Joi = require('joi');

// ── Reusable field schemas ────────────────────────────────────────────────────

const emailField = Joi.string().email().lowercase().trim().required().messages({
  'string.email': 'Please provide a valid email address.',
  'any.required': 'Email is required.',
});

const passwordField = Joi.string()
  .min(8)
  .max(128)
  .pattern(/^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[!@#$%^&*()_+\-=[\]{};':"\\|,.<>/?])/)
  .required()
  .messages({
    'string.min': 'Password must be at least 8 characters.',
    'string.max': 'Password cannot exceed 128 characters.',
    'string.pattern.base':
      'Password must contain uppercase, lowercase, a digit, and a special character.',
    'any.required': 'Password is required.',
  });

const otpField = Joi.string()
  .length(6)
  .pattern(/^\d+$/)
  .required()
  .messages({
    'string.length': 'OTP must be exactly 6 digits.',
    'string.pattern.base': 'OTP must be numeric.',
    'any.required': 'OTP is required.',
  });

const mfaCodeField = Joi.string()
  .length(6)
  .pattern(/^\d+$/)
  .required()
  .messages({
    'string.length': 'MFA code must be exactly 6 digits.',
    'string.pattern.base': 'MFA code must be numeric.',
    'any.required': 'MFA code is required.',
  });

// ── Exported Validators ───────────────────────────────────────────────────────

const registerSchema = Joi.object({
  firstName: Joi.string().trim().min(1).max(50).required().messages({
    'any.required': 'First name is required.',
  }),
  lastName: Joi.string().trim().min(1).max(50).required().messages({
    'any.required': 'Last name is required.',
  }),
  email: emailField,
  password: passwordField,
  confirmPassword: Joi.string().valid(Joi.ref('password')).required().messages({
    'any.only': 'Passwords do not match.',
    'any.required': 'Confirm password is required.',
  }),
});

const loginSchema = Joi.object({
  email: emailField,
  password: Joi.string().required().messages({ 'any.required': 'Password is required.' }),
  mfaCode: Joi.string().length(6).pattern(/^\d+$/).optional(),
});

const refreshTokenSchema = Joi.object({
  refreshToken: Joi.string().required().messages({
    'any.required': 'Refresh token is required.',
  }),
});

const logoutSchema = Joi.object({
  refreshToken: Joi.string().required().messages({
    'any.required': 'Refresh token is required.',
  }),
});

const verifyEmailSchema = Joi.object({
  email: emailField,
  otp: otpField,
});

const resendVerificationSchema = Joi.object({
  email: emailField,
});

const forgotPasswordSchema = Joi.object({
  email: emailField,
});

const resetPasswordSchema = Joi.object({
  email: emailField,
  otp: otpField,
  newPassword: passwordField,
  confirmPassword: Joi.string().valid(Joi.ref('newPassword')).required().messages({
    'any.only': 'Passwords do not match.',
    'any.required': 'Confirm password is required.',
  }),
});

const changePasswordSchema = Joi.object({
  currentPassword: Joi.string().required().messages({
    'any.required': 'Current password is required.',
  }),
  newPassword: passwordField,
  confirmPassword: Joi.string().valid(Joi.ref('newPassword')).required().messages({
    'any.only': 'Passwords do not match.',
    'any.required': 'Confirm password is required.',
  }),
});

const mfaVerifySchema = Joi.object({
  mfaCode: mfaCodeField,
});

const mfaDisableSchema = Joi.object({
  password: Joi.string().required().messages({
    'any.required': 'Password is required to disable MFA.',
  }),
});

module.exports = {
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
};
