'use strict';

const { expect } = require('chai');
const sinon = require('sinon');

// Modules under test and dependencies to stub
const authService = require('../../src/services/auth.service');
const User = require('../../src/models/User.model');
const emailService = require('../../src/services/email.service');
const auditService = require('../../src/services/audit.service');
const AppError = require('../../src/utils/AppError');
const { AUDIT_EVENTS } = require('../../src/utils/constants');

describe('Auth Service - register() Unit Tests', () => {
  let findOneStub;
  let createStub;
  let sendVerificationEmailStub;
  let recordAuditStub;

  const mockUserPayload = {
    firstName: 'Jane',
    lastName: 'Doe',
    email: 'jane.doe@example.com',
    password: 'Password123!',
  };

  const mockReq = {
    ip: '192.168.1.1',
    get: sinon.stub().withArgs('user-agent').returns('Mozilla/5.0 TestAgent'),
    socket: { remoteAddress: '192.168.1.1' },
  };

  beforeEach(() => {
    // Stub Mongoose Model methods so no database calls are made
    findOneStub = sinon.stub(User, 'findOne');
    createStub = sinon.stub(User, 'create');

    // Stub dependent external services
    sendVerificationEmailStub = sinon.stub(emailService, 'sendVerificationEmail').resolves();
    recordAuditStub = sinon.stub(auditService, 'record').returns();
  });

  afterEach(() => {
    sinon.restore();
  });

  it('should successfully register a new user, send verification email, and record audit event', async () => {
    // 1. Arrange: No existing user found
    findOneStub.resolves(null);

    const createdUserMock = {
      _id: '507f1f77bcf86cd799439011',
      firstName: mockUserPayload.firstName,
      lastName: mockUserPayload.lastName,
      email: mockUserPayload.email,
      isEmailVerified: false,
    };

    createStub.resolves(createdUserMock);

    // 2. Act
    const result = await authService.register(mockUserPayload, mockReq);

    // 3. Assert
    // Check User.findOne called with the requested email
    expect(findOneStub.calledOnceWith({ email: mockUserPayload.email })).to.be.true;

    // Check User.create called with correct user details and a 6-digit OTP
    expect(createStub.calledOnce).to.be.true;
    const createArgs = createStub.firstCall.args[0];
    expect(createArgs.firstName).to.equal(mockUserPayload.firstName);
    expect(createArgs.lastName).to.equal(mockUserPayload.lastName);
    expect(createArgs.email).to.equal(mockUserPayload.email);
    expect(createArgs.password).to.equal(mockUserPayload.password);
    expect(createArgs.emailVerificationOTP).to.match(/^\d{6}$/);
    expect(createArgs.emailVerificationOTPExpires).to.be.instanceOf(Date);
    expect(createArgs.emailVerificationOTPExpires.getTime()).to.be.greaterThan(Date.now());

    // Check verification email sent with correct OTP
    expect(sendVerificationEmailStub.calledOnce).to.be.true;
    const emailArgs = sendVerificationEmailStub.firstCall.args[0];
    expect(emailArgs.email).to.equal(mockUserPayload.email);
    expect(emailArgs.firstName).to.equal(mockUserPayload.firstName);
    expect(emailArgs.otp).to.equal(createArgs.emailVerificationOTP);

    // Check audit log recorded with correct event & metadata
    expect(recordAuditStub.calledOnce).to.be.true;
    const auditArgs = recordAuditStub.firstCall.args[0];
    expect(auditArgs.userId).to.equal(createdUserMock._id);
    expect(auditArgs.email).to.equal(mockUserPayload.email);
    expect(auditArgs.event).to.equal(AUDIT_EVENTS.REGISTER);
    expect(auditArgs.success).to.be.true;
    expect(auditArgs.ip).to.equal('192.168.1.1');
    expect(auditArgs.userAgent).to.equal('Mozilla/5.0 TestAgent');

    // Return value should be the created user
    expect(result).to.deep.equal(createdUserMock);
  });

  it('should throw an AppError (409 Conflict) if user email already exists', async () => {
    // 1. Arrange: User already exists
    const existingUser = {
      _id: '507f1f77bcf86cd799439099',
      email: mockUserPayload.email,
    };
    findOneStub.resolves(existingUser);

    // 2. Act & Assert
    try {
      await authService.register(mockUserPayload, mockReq);
      expect.fail('Expected register() to throw an AppError, but it did not.');
    } catch (err) {
      expect(err).to.be.instanceOf(AppError);
      expect(err.statusCode).to.equal(409);
      expect(err.message).to.equal('An account with this email already exists.');
    }

    // Ensure database creation and email sending were not invoked
    expect(createStub.called).to.be.false;
    expect(sendVerificationEmailStub.called).to.be.false;
    expect(recordAuditStub.called).to.be.false;
  });

  it('should handle missing request headers gracefully when extracting metadata', async () => {
    findOneStub.resolves(null);
    const createdUserMock = {
      _id: '507f1f77bcf86cd799439012',
      email: mockUserPayload.email,
    };
    createStub.resolves(createdUserMock);

    // Request object with no IP or User-Agent headers
    const emptyReq = {};

    const result = await authService.register(mockUserPayload, emptyReq);

    expect(result).to.deep.equal(createdUserMock);
    expect(recordAuditStub.calledOnce).to.be.true;
    const auditArgs = recordAuditStub.firstCall.args[0];
    expect(auditArgs.ip).to.equal('');
    expect(auditArgs.userAgent).to.equal('');
  });

  it('should propagate database errors when User.create fails', async () => {
    findOneStub.resolves(null);
    const dbError = new Error('Database connection dropped');
    createStub.rejects(dbError);

    try {
      await authService.register(mockUserPayload, mockReq);
      expect.fail('Expected register() to reject, but it resolved.');
    } catch (err) {
      expect(err).to.equal(dbError);
      expect(err.message).to.equal('Database connection dropped');
    }

    // Verification email and audit logging should not proceed if user creation fails
    expect(sendVerificationEmailStub.called).to.be.false;
    expect(recordAuditStub.called).to.be.false;
  });
});
