'use strict';

const { expect } = require('chai');
const sinon = require('sinon');

const authController = require('../../src/controllers/auth.controller');
const authService = require('../../src/services/auth.service');

describe('Auth Controller - register() Unit Tests', () => {
  let registerServiceStub;

  beforeEach(() => {
    registerServiceStub = sinon.stub(authService, 'register');
  });

  afterEach(() => {
    sinon.restore();
  });

  it('should call authService.register and return 201 with success envelope', async () => {
    const mockUser = {
      _id: '507f1f77bcf86cd799439011',
      firstName: 'Jane',
      lastName: 'Doe',
      email: 'jane@example.com',
    };

    registerServiceStub.resolves(mockUser);

    const req = {
      body: {
        firstName: 'Jane',
        lastName: 'Doe',
        email: 'jane@example.com',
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

    await authController.register(req, res, next);

    expect(registerServiceStub.calledOnceWith(req.body, req)).to.be.true;
    expect(res.statusCode).to.equal(201);
    expect(res.responseData.success).to.be.true;
    expect(res.responseData.message).to.include('Registration successful');
    expect(res.responseData.data.user).to.deep.equal(mockUser);
    expect(next.called).to.be.false;
  });

  it('should pass error to next() when service fails', async () => {
    const error = new Error('Service error');
    registerServiceStub.rejects(error);

    const req = { body: {} };
    const res = {
      status: sinon.stub().returnsThis(),
      json: sinon.stub().returnsThis(),
    };
    const next = sinon.spy();

    await authController.register(req, res, next);

    expect(next.calledOnceWith(error)).to.be.true;
  });
});
