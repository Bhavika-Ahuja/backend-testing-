'use strict';

const morgan = require('morgan');
const logger = require('../config/logger');
const { NODE_ENV } = require('../config/env');

// Pipe Morgan HTTP logs into Winston
const stream = {
  write: (message) => logger.http(message.trim()),
};

const requestLogger = morgan(
  NODE_ENV === 'production' ? 'combined' : 'dev',
  { stream }
);

module.exports = { requestLogger };
