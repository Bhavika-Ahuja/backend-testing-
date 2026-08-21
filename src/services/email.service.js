'use strict';

const nodemailer = require('nodemailer');
const logger = require('../config/logger');
const {
  SMTP_HOST,
  SMTP_PORT,
  SMTP_SECURE,
  SMTP_USER,
  SMTP_PASS,
  EMAIL_FROM_NAME,
  EMAIL_FROM_ADDRESS,
} = require('../config/env');

// ── Transport Setup ───────────────────────────────────────────────────────────

let transporter;
const isStub = !SMTP_HOST;

if (isStub) {
  logger.warn('[Email] SMTP_HOST not set — using console-log stub. No real emails will be sent.');
} else {
  transporter = nodemailer.createTransport({
    host: SMTP_HOST,
    port: SMTP_PORT,
    secure: SMTP_SECURE,
    auth: { user: SMTP_USER, pass: SMTP_PASS },
  });
}

/**
 * Internal send wrapper — logs if stub, sends if real SMTP.
 */
const send = async ({ to, subject, html }) => {
  if (isStub) {
    logger.info('[Email STUB]', { to, subject, html });
    return;
  }
  await transporter.sendMail({
    from: `"${EMAIL_FROM_NAME}" <${EMAIL_FROM_ADDRESS}>`,
    to,
    subject,
    html,
  });
  logger.debug('[Email] Sent', { to, subject });
};

// ── Public Methods ────────────────────────────────────────────────────────────

/**
 * Send email verification OTP.
 * @param {{ email: string, firstName: string, otp: string }} params
 */
const sendVerificationEmail = async ({ email, firstName, otp }) => {
  await send({
    to: email,
    subject: 'Verify Your Email Address',
    html: `
      <div style="font-family:sans-serif;max-width:600px;margin:auto">
        <h2>Hi ${firstName},</h2>
        <p>Use the following OTP to verify your email address. It expires in <strong>10 minutes</strong>.</p>
        <div style="font-size:36px;font-weight:bold;letter-spacing:8px;padding:20px;background:#f4f4f4;border-radius:8px;text-align:center">
          ${otp}
        </div>
        <p style="color:#999;font-size:12px;margin-top:24px">
          If you did not create an account, you can safely ignore this email.
        </p>
      </div>
    `,
  });
};

/**
 * Send password reset OTP / link.
 * @param {{ email: string, firstName: string, otp: string }} params
 */
const sendPasswordResetEmail = async ({ email, firstName, otp }) => {
  await send({
    to: email,
    subject: 'Reset Your Password',
    html: `
      <div style="font-family:sans-serif;max-width:600px;margin:auto">
        <h2>Hi ${firstName},</h2>
        <p>We received a request to reset your password. Use the OTP below. It expires in <strong>60 minutes</strong>.</p>
        <div style="font-size:36px;font-weight:bold;letter-spacing:8px;padding:20px;background:#f4f4f4;border-radius:8px;text-align:center">
          ${otp}
        </div>
        <p style="color:#999;font-size:12px;margin-top:24px">
          If you did not request this, please ignore this email. Your password will not change.
        </p>
      </div>
    `,
  });
};

/**
 * Send password changed confirmation.
 * @param {{ email: string, firstName: string }} params
 */
const sendPasswordChangedEmail = async ({ email, firstName }) => {
  await send({
    to: email,
    subject: 'Your Password Was Changed',
    html: `
      <div style="font-family:sans-serif;max-width:600px;margin:auto">
        <h2>Hi ${firstName},</h2>
        <p>Your password was successfully changed. If this was not you, please contact support immediately.</p>
      </div>
    `,
  });
};

module.exports = {
  sendVerificationEmail,
  sendPasswordResetEmail,
  sendPasswordChangedEmail,
};
