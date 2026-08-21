'use strict';

const { expect } = require('chai');
const sinon = require('sinon');

const authService = require('../../src/services/auth.service');
const User = require('../../src/models/User.model');
const tokenService = require('../../src/services/token.service');
const mfaService = require('../../src/services/mfa.service');
const auditService = require('../../src/services/audit.service');
const AppError = require('../../src/utils/AppError');
const { AUDIT_EVENTS } = require('../../src/utils/constants');

describe('Auth Service - login() Unit Tests', () => {
  let findOneStub;
  let findByIdStub;
  let signAccessTokenStub;
  let signRefreshTokenStub;
  let assertValidTOTPStub;
  let recordAuditStub;

  const mockCredentials = {
    email: 'user@example.com',
    password: 'Password123!',
  };

  const mockReq = {
    ip: '127.0.0.1',
    get: sinon.stub().withArgs('user-agent').returns('MochaTestRunner'),
  };

  // Helper to create a chainable mock User query with select()
  const createMockQuery = (resolvedValue) => ({
    select: sinon.stub().resolves(resolvedValue),
  });

  beforeEach(() => {
    findOneStub = sinon.stub(User, 'findOne');
    findByIdStub = sinon.stub(User, 'findById');
    signAccessTokenStub = sinon.stub(tokenService, 'signAccessToken');
    signRefreshTokenStub = sinon.stub(tokenService, 'signRefreshToken');
    assertValidTOTPStub = sinon.stub(mfaService, 'assertValidTOTP');
    recordAuditStub = sinon.stub(auditService, 'record');
  });

  afterEach(() => {
    sinon.restore();
  });

  it('should successfully authenticate user, return tokens, reset attempts, and log audit event', async () => {
    const mockUser = {
      _id: '507f1f77bcf86cd799439011',
      email: mockCredentials.email,
      isActive: true,
      isLocked: false,
      mfaEnabled: false,
      comparePassword: sinon.stub().resolves(true),
      resetLoginAttempts: sinon.stub().resolves(),
    };

    findOneStub.returns(createMockQuery(mockUser));
    signAccessTokenStub.returns('mock.access.token');
    signRefreshTokenStub.resolves('mock.refresh.token');

    const result = await authService.login(mockCredentials, mockReq);

    expect(mockUser.comparePassword.calledOnceWith(mockCredentials.password)).to.be.true;
    expect(mockUser.resetLoginAttempts.calledOnce).to.be.true;
    expect(signAccessTokenStub.calledOnce).to.be.true;
    expect(signRefreshTokenStub.calledOnce).to.be.true;

    expect(recordAuditStub.calledOnce).to.be.true;
    const auditArgs = recordAuditStub.firstCall.args[0];
    expect(auditArgs.event).to.equal(AUDIT_EVENTS.LOGIN_SUCCESS);
    expect(auditArgs.success).to.be.true;
    expect(auditArgs.email).to.equal(mockCredentials.email);

    expect(result).to.deep.equal({
      accessToken: 'mock.access.token',
      refreshToken: 'mock.refresh.token',
      user: mockUser,
    });
  });

  it('should throw 401 when user is not found', async () => {
    findOneStub.returns(createMockQuery(null));

    try {
      await authService.login(mockCredentials, mockReq);
      expect.fail('Expected login() to throw 401');
    } catch (err) {
      expect(err).to.be.instanceOf(AppError);
      expect(err.statusCode).to.equal(401);
      expect(err.message).to.equal('Invalid email or password.');
    }

    expect(recordAuditStub.calledOnce).to.be.true;
    const auditArgs = recordAuditStub.firstCall.args[0];
    expect(auditArgs.event).to.equal(AUDIT_EVENTS.LOGIN_FAILED);
    expect(auditArgs.success).to.be.false;
    expect(auditArgs.meta.reason).to.equal('user_not_found_or_inactive');
  });

  it('should throw 401 when user account is inactive', async () => {
    const inactiveUser = {
      _id: '507f1f77bcf86cd799439012',
      email: mockCredentials.email,
      isActive: false,
    };
    findOneStub.returns(createMockQuery(inactiveUser));

    try {
      await authService.login(mockCredentials, mockReq);
      expect.fail('Expected login() to throw 401');
    } catch (err) {
      expect(err).to.be.instanceOf(AppError);
      expect(err.statusCode).to.equal(401);
    }
  });

  it('should throw 423 when user account is locked', async () => {
    const lockedUser = {
      _id: '507f1f77bcf86cd799439013',
      email: mockCredentials.email,
      isActive: true,
      isLocked: true,
    };
    findOneStub.returns(createMockQuery(lockedUser));

    try {
      await authService.login(mockCredentials, mockReq);
      expect.fail('Expected login() to throw 423');
    } catch (err) {
      expect(err).to.be.instanceOf(AppError);
      expect(err.statusCode).to.equal(423);
      expect(err.message).to.include('Account is temporarily locked');
    }

    expect(recordAuditStub.calledOnce).to.be.true;
    expect(recordAuditStub.firstCall.args[0].meta.reason).to.equal('account_locked');
  });

  it('should increment attempts and throw 401 on incorrect password', async () => {
    const mockUser = {
      _id: '507f1f77bcf86cd799439014',
      email: mockCredentials.email,
      isActive: true,
      isLocked: false,
      comparePassword: sinon.stub().resolves(false),
      incrementLoginAttempts: sinon.stub().resolves(),
    };
    findOneStub.returns(createMockQuery(mockUser));
    findByIdStub.resolves({ isLocked: false });

    try {
      await authService.login(mockCredentials, mockReq);
      expect.fail('Expected login() to throw 401');
    } catch (err) {
      expect(err).to.be.instanceOf(AppError);
      expect(err.statusCode).to.equal(401);
      expect(err.message).to.equal('Invalid email or password.');
    }

    expect(mockUser.incrementLoginAttempts.calledOnce).to.be.true;
    expect(recordAuditStub.calledOnce).to.be.true;
    expect(recordAuditStub.firstCall.args[0].meta.reason).to.equal('invalid_password');
  });

  it('should record ACCOUNT_LOCKED event if invalid password causes account to lock', async () => {
    const mockUser = {
      _id: '507f1f77bcf86cd799439015',
      email: mockCredentials.email,
      isActive: true,
      isLocked: false,
      comparePassword: sinon.stub().resolves(false),
      incrementLoginAttempts: sinon.stub().resolves(),
    };
    findOneStub.returns(createMockQuery(mockUser));
    findByIdStub.resolves({ isLocked: true });

    try {
      await authService.login(mockCredentials, mockReq);
    } catch (err) {
      expect(err.statusCode).to.equal(401);
    }

    expect(recordAuditStub.calledTwice).to.be.true;
    expect(recordAuditStub.firstCall.args[0].event).to.equal(AUDIT_EVENTS.ACCOUNT_LOCKED);
    expect(recordAuditStub.secondCall.args[0].event).to.equal(AUDIT_EVENTS.LOGIN_FAILED);
  });

  it('should prompt for MFA challenge when user has MFA enabled and no mfaCode is provided', async () => {
    const mfaUser = {
      _id: '507f1f77bcf86cd799439016',
      email: mockCredentials.email,
      isActive: true,
      isLocked: false,
      mfaEnabled: true,
      comparePassword: sinon.stub().resolves(true),
    };
    findOneStub.returns(createMockQuery(mfaUser));

    const result = await authService.login(mockCredentials, mockReq);

    expect(result).to.deep.equal({ mfaRequired: true });
    expect(signAccessTokenStub.called).to.be.false;
    expect(signRefreshTokenStub.called).to.be.false;
  });

  it('should verify MFA code and complete login when valid mfaCode is provided', async () => {
    const mfaUser = {
      _id: '507f1f77bcf86cd799439017',
      email: mockCredentials.email,
      isActive: true,
      isLocked: false,
      mfaEnabled: true,
      mfaSecret: 'JBSWY3DPEHPK3PXP',
      comparePassword: sinon.stub().resolves(true),
      resetLoginAttempts: sinon.stub().resolves(),
    };
    findOneStub.returns(createMockQuery(mfaUser));
    assertValidTOTPStub.returns(true);
    signAccessTokenStub.returns('mock.access.token');
    signRefreshTokenStub.resolves('mock.refresh.token');

    const result = await authService.login(
      { ...mockCredentials, mfaCode: '123456' },
      mockReq
    );

    expect(assertValidTOTPStub.calledOnceWith('123456', 'JBSWY3DPEHPK3PXP')).to.be.true;
    expect(mfaUser.resetLoginAttempts.calledOnce).to.be.true;
    expect(result.accessToken).to.equal('mock.access.token');
    expect(result.refreshToken).to.equal('mock.refresh.token');
  });

  it('should throw when invalid MFA code is provided for MFA-enabled user', async () => {
    const mfaUser = {
      _id: '507f1f77bcf86cd799439018',
      email: mockCredentials.email,
      isActive: true,
      isLocked: false,
      mfaEnabled: true,
      mfaSecret: 'JBSWY3DPEHPK3PXP',
      comparePassword: sinon.stub().resolves(true),
    };
    findOneStub.returns(createMockQuery(mfaUser));
    assertValidTOTPStub.throws(new AppError('Invalid or expired MFA code.', 401));

    try {
      await authService.login(
        { ...mockCredentials, mfaCode: '000000' },
        mockReq
      );
      expect.fail('Expected login() to throw MFA error');
    } catch (err) {
      expect(err).to.be.instanceOf(AppError);
      expect(err.statusCode).to.equal(401);
      expect(err.message).to.equal('Invalid or expired MFA code.');
    }

    expect(signAccessTokenStub.called).to.be.false;
  });
});
