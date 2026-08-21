'use strict';

const { verifyAccessToken } = require('../services/token.service');
const User = require('../models/User.model');
const AppError = require('../utils/AppError');
const catchAsync = require('../utils/catchAsync');

/**
 * Authenticate middleware — validates Bearer JWT access token.
 * Attaches req.user on success.
 */
const authenticate = catchAsync(async (req, res, next) => {
  // 1. Extract token from Authorization header
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    throw new AppError('No access token provided. Please log in.', 401);
  }

  const token = authHeader.split(' ')[1];

  // 2. Verify token signature + expiry
  const decoded = verifyAccessToken(token);

  // 3. Confirm user still exists and is active
  const user = await User.findById(decoded.sub).select('+passwordChangedAt +isActive');
  if (!user || !user.isActive) {
    throw new AppError('The account associated with this token no longer exists.', 401);
  }

  // 4. Check if password was changed after token was issued
  if (user.wasPasswordChangedAfter(decoded.iat)) {
    throw new AppError('Password was recently changed. Please log in again.', 401);
  }

  req.user = user;
  req.userId = user._id.toString();
  next();
});

module.exports = { authenticate };
