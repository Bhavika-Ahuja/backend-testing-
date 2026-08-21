'use strict';

const { expect } = require('chai');
const sinon = require('sinon');

const authController = require('../../src/controllers/auth.controller');
const authService = require('../../src/services/auth.service');

describe('Auth Controller - login() Unit Tests', () => {
  let loginServiceStub;

  beforeEach(() => {
    loginServiceStub = sinon.stub(authService, 'login');
  });

  afterEach(() => {
    sinon.restore();
  });

  it('should return 200 with tokens and user on successful login', async () => {
    const mockUser = {
      _id: '507f1f77bcf86cd799439011',
      email: 'user@example.com',
    };

    loginServiceStub.resolves({
      accessToken: 'access.jwt.token',
      refreshToken: 'refresh.jwt.token',
      user: mockUser,
    });

    const req = {
      body: {
        email: 'user@example.com',
        password: 'Password123!',
      },
    };

    const res = {
      statusCode: null,
      responseData: null,
      status(code) {
        this.statusCode = code;
        return this;
      },
      json(data) {
        this.responseData = data;
        return this;
      },
    };

    const next = sinon.spy();

    await authController.login(req, res, next);

    expect(loginServiceStub.calledOnceWith(req.body, req)).to.be.true;
    expect(res.statusCode).to.equal(200);
    expect(res.responseData.success).to.be.true;
    expect(res.responseData.message).to.equal('Login successful.');
    expect(res.responseData.data.accessToken).to.equal('access.jwt.token');
    expect(res.responseData.data.refreshToken).to.equal('refresh.jwt.token');
    expect(res.responseData.data.user).to.deep.equal(mockUser);
    expect(next.called).to.be.false;
  });

  it('should return 200 with mfaRequired flag when MFA challenge is triggered', async () => {
    loginServiceStub.resolves({ mfaRequired: true });

    const req = {
      body: {
        email: 'user@example.com',
        password: 'Password123!',
      },
    };

    const res = {
      statusCode: null,
      responseData: null,
      status(code) {
        this.statusCode = code;
        return this;
      },
      json(data) {
        this.responseData = data;
        return this;
      },
    };

    const next = sinon.spy();

    await authController.login(req, res, next);

    expect(res.statusCode).to.equal(200);
    expect(res.responseData.success).to.be.true;
    expect(res.responseData.message).to.equal('MFA code required.');
    expect(res.responseData.data.mfaRequired).to.be.true;
    expect(next.called).to.be.false;
  });

  it('should pass error to next() when login service rejects', async () => {
    const authError = new Error('Invalid email or password.');
    loginServiceStub.rejects(authError);

    const req = { body: {} };
    const res = {
      status: sinon.stub().returnsThis(),
      json: sinon.stub().returnsThis(),
    };
    const next = sinon.spy();

    await authController.login(req, res, next);

    expect(next.calledOnceWith(authError)).to.be.true;
  });
});
