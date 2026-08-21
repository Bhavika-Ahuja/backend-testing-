'use strict';

const { expect } = require('chai');
const { loginSchema } = require('../../src/validators/auth.validators');

describe('Login Validator - loginSchema Unit Tests', () => {
  const validLogin = {
    email: 'user@example.com',
    password: 'Password123!',
  };

  it('should pass validation with valid email and password', () => {
    const { error, value } = loginSchema.validate(validLogin);
    expect(error).to.be.undefined;
    expect(value.email).to.equal('user@example.com');
  });

  it('should pass validation when optional mfaCode is provided as 6 digits', () => {
    const payload = { ...validLogin, mfaCode: '123456' };
    const { error, value } = loginSchema.validate(payload);
    expect(error).to.be.undefined;
    expect(value.mfaCode).to.equal('123456');
  });

  it('should fail when email is invalid', () => {
    const payload = { ...validLogin, email: 'not-valid-email' };
    const { error } = loginSchema.validate(payload);
    expect(error).to.exist;
    expect(error.details[0].message).to.include('valid email');
  });

  it('should fail when password is empty or missing', () => {
    const payload = { email: 'user@example.com' };
    const { error } = loginSchema.validate(payload);
    expect(error).to.exist;
    expect(error.details[0].message).to.include('Password is required');
  });

  it('should fail when mfaCode is not 6 digits', () => {
    const payload = { ...validLogin, mfaCode: '123' };
    const { error } = loginSchema.validate(payload);
    expect(error).to.exist;
  });

  it('should fail when mfaCode contains non-numeric characters', () => {
    const payload = { ...validLogin, mfaCode: 'abc123' };
    const { error } = loginSchema.validate(payload);
    expect(error).to.exist;
  });
});
