'use strict';

const { expect } = require('chai');
const { registerSchema } = require('../../src/validators/auth.validators');

describe('Registration Validator - registerSchema Unit Tests', () => {
  const validPayload = {
    firstName: 'John',
    lastName: 'Doe',
    email: 'john.doe@example.com',
    password: 'StrongPassword123!',
    confirmPassword: 'StrongPassword123!',
  };

  it('should pass validation for a valid registration payload', () => {
    const { error, value } = registerSchema.validate(validPayload);
    expect(error).to.be.undefined;
    expect(value.email).to.equal('john.doe@example.com');
  });

  it('should fail when passwords do not match', () => {
    const payload = { ...validPayload, confirmPassword: 'DifferentPassword123!' };
    const { error } = registerSchema.validate(payload);
    expect(error).to.exist;
    expect(error.details[0].message).to.include('Passwords do not match');
  });

  it('should fail when password is shorter than 8 characters', () => {
    const payload = { ...validPayload, password: 'Pass1!', confirmPassword: 'Pass1!' };
    const { error } = registerSchema.validate(payload);
    expect(error).to.exist;
    expect(error.details[0].message).to.include('at least 8 characters');
  });

  it('should fail when password lacks special character or numbers or uppercase', () => {
    const payload = { ...validPayload, password: 'passwordonly', confirmPassword: 'passwordonly' };
    const { error } = registerSchema.validate(payload);
    expect(error).to.exist;
    expect(error.details[0].message).to.include('Password must contain');
  });

  it('should fail when email is invalid', () => {
    const payload = { ...validPayload, email: 'not-an-email' };
    const { error } = registerSchema.validate(payload);
    expect(error).to.exist;
    expect(error.details[0].message).to.include('valid email');
  });

  it('should fail when required fields are missing', () => {
    const { error } = registerSchema.validate({});
    expect(error).to.exist;
    expect(error.details.length).to.be.greaterThan(0);
  });
});
