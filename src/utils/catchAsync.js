'use strict';

/**
 * Wraps async route handlers to eliminate try/catch boilerplate.
 * Passes any rejected promise to Express's next() error handler.
 *
 * @param {Function} fn - Async express handler (req, res, next)
 * @returns {Function} Express middleware
 */
const catchAsync = (fn) => (req, res, next) => {
  return Promise.resolve(fn(req, res, next)).catch(next);
};

module.exports = catchAsync;
