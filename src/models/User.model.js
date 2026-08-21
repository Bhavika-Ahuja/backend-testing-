'use strict';

const mongoose = require('mongoose');
const bcrypt = require('bcryptjs');
const { BCRYPT_ROUNDS } = require('../config/env');
const { COMMON_PASSWORDS } = require('../utils/constants');

const userSchema = new mongoose.Schema(
  {
    // ── Identity ──────────────────────────────────────────────────────────────
    firstName: {
      type: String,
      required: [true, 'First name is required'],
      trim: true,
      maxlength: [50, 'First name cannot exceed 50 characters'],
    },
    lastName: {
      type: String,
      required: [true, 'Last name is required'],
      trim: true,
      maxlength: [50, 'Last name cannot exceed 50 characters'],
    },
    email: {
      type: String,
      required: [true, 'Email is required'],
      unique: true,
      lowercase: true,
      trim: true,
      match: [/^\S+@\S+\.\S+$/, 'Please provide a valid email'],
    },

    // ── Password ──────────────────────────────────────────────────────────────
    password: {
      type: String,
      required: [true, 'Password is required'],
      minlength: [8, 'Password must be at least 8 characters'],
      select: false, // Never returned in queries by default
    },
    /** Stores hashes of last 5 passwords to prevent reuse */
    passwordHistory: {
      type: [String],
      default: [],
      select: false,
    },
    passwordChangedAt: {
      type: Date,
      select: false,
    },

    // ── Email Verification ────────────────────────────────────────────────────
    isEmailVerified: {
      type: Boolean,
      default: false,
    },
    emailVerificationOTP: {
      type: String,
      select: false,
    },
    emailVerificationOTPExpires: {
      type: Date,
      select: false,
    },

    // ── Password Reset ────────────────────────────────────────────────────────
    passwordResetToken: {
      type: String,
      select: false,
    },
    passwordResetExpires: {
      type: Date,
      select: false,
    },

    // ── Account Lockout ───────────────────────────────────────────────────────
    loginAttempts: {
      type: Number,
      default: 0,
    },
    lockUntil: {
      type: Date,
    },

    // ── MFA ───────────────────────────────────────────────────────────────────
    mfaEnabled: {
      type: Boolean,
      default: false,
    },
    mfaSecret: {
      type: String,
      select: false,
    },
    /** Temporary secret during setup — cleared once MFA is confirmed */
    mfaTempSecret: {
      type: String,
      select: false,
    },

    // ── Account Status ────────────────────────────────────────────────────────
    isActive: {
      type: Boolean,
      default: true,
    },
  },
  {
    timestamps: true,
    versionKey: false,
  }
);

// ── Indexes ──────────────────────────────────────────────────────────────────
userSchema.index({ email: 1 }, { unique: true });
userSchema.index({ lockUntil: 1 }, { expireAfterSeconds: 0, sparse: true });

// ── Virtuals ─────────────────────────────────────────────────────────────────
userSchema.virtual('fullName').get(function () {
  return `${this.firstName} ${this.lastName}`;
});

userSchema.virtual('isLocked').get(function () {
  return !!(this.lockUntil && this.lockUntil > Date.now());
});

// ── Pre-save Middleware ───────────────────────────────────────────────────────
userSchema.pre('save', async function (next) {
  if (!this.isModified('password')) return next();

  // Validate password policy
  const policy = /^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[!@#$%^&*()_+\-=[\]{};':"\\|,.<>/?]).{8,}$/;
  if (!policy.test(this.password)) {
    return next(
      new Error(
        'Password must contain at least one uppercase letter, one lowercase letter, one digit, and one special character.'
      )
    );
  }

  // Reject common passwords
  if (COMMON_PASSWORDS.has(this.password.toLowerCase())) {
    return next(new Error('Password is too common. Please choose a stronger password.'));
  }

  // Check password reuse (last 5)
  if (this.passwordHistory && this.passwordHistory.length > 0) {
    for (const oldHash of this.passwordHistory) {
      const isReused = await bcrypt.compare(this.password, oldHash);
      if (isReused) {
        return next(new Error('You cannot reuse any of your last 5 passwords.'));
      }
    }
  }

  // Hash new password
  const hash = await bcrypt.hash(this.password, BCRYPT_ROUNDS);

  // Rotate history (keep last 5)
  this.passwordHistory = [hash, ...(this.passwordHistory || [])].slice(0, 5);

  this.password = hash;
  this.passwordChangedAt = new Date();
  next();
});

// ── Instance Methods ──────────────────────────────────────────────────────────

/**
 * Compare a plain-text password with the stored hash.
 * @param {string} candidatePassword
 * @returns {Promise<boolean>}
 */
userSchema.methods.comparePassword = async function (candidatePassword) {
  return bcrypt.compare(candidatePassword, this.password);
};

/**
 * Increment failed login attempts and lock the account if threshold is reached.
 * @param {number} maxAttempts
 * @param {number} lockTimeMinutes
 */
userSchema.methods.incrementLoginAttempts = async function (maxAttempts, lockTimeMinutes) {
  // If lock has expired, reset counter
  if (this.lockUntil && this.lockUntil < Date.now()) {
    return this.updateOne({
      $set: { loginAttempts: 1 },
      $unset: { lockUntil: 1 },
    });
  }

  const updates = { $inc: { loginAttempts: 1 } };

  // Lock account if max attempts reached (and not already locked)
  if (this.loginAttempts + 1 >= maxAttempts && !this.isLocked) {
    updates.$set = {
      lockUntil: new Date(Date.now() + lockTimeMinutes * 60 * 1000),
    };
  }

  return this.updateOne(updates);
};

/** Reset login attempts on successful login */
userSchema.methods.resetLoginAttempts = async function () {
  return this.updateOne({
    $set: { loginAttempts: 0 },
    $unset: { lockUntil: 1 },
  });
};

/**
 * Returns true if the JWT was issued before a password change.
 * @param {number} jwtIssuedAt - JWT iat claim (seconds since epoch)
 */
userSchema.methods.wasPasswordChangedAfter = function (jwtIssuedAt) {
  if (this.passwordChangedAt) {
    const changedTimestamp = parseInt(this.passwordChangedAt.getTime() / 1000, 10);
    return jwtIssuedAt < changedTimestamp;
  }
  return false;
};

// ── toJSON Transform ──────────────────────────────────────────────────────────
userSchema.set('toJSON', {
  virtuals: true,
  transform(doc, ret) {
    delete ret._id;
    delete ret.password;
    delete ret.passwordHistory;
    delete ret.emailVerificationOTP;
    delete ret.emailVerificationOTPExpires;
    delete ret.passwordResetToken;
    delete ret.passwordResetExpires;
    delete ret.mfaSecret;
    delete ret.mfaTempSecret;
    delete ret.loginAttempts;
    delete ret.lockUntil;
    return ret;
  },
});

module.exports = mongoose.model('User', userSchema);
