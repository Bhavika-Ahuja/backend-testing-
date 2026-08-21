'use strict';

const AppError = require('../utils/AppError');

/**
 * Joi request validation middleware factory.
 * Validates req.body against the provided Joi schema.
 *
 * @param {import('joi').ObjectSchema} schema
 * @returns {Function} Express middleware
 */
const validate = (schema) => (req, res, next) => {
  const { error, value } = schema.validate(req.body, {
    abortEarly: false,        // collect all errors at once
    allowUnknown: false,      // reject unknown fields
    stripUnknown: true,       // remove unknown fields from req.body
  });

  if (error) {
    const errors = error.details.map((d) => ({
      field: d.context?.key || d.path.join('.'),
      message: d.message.replace(/['"]/g, ''),
    }));
    return next(new AppError('Validation failed.', 422, errors));
  }

  req.body = value; // use the sanitized value
  next();
};

module.exports = { validate };
