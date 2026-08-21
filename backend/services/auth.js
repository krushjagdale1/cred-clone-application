const db = require('../models');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const encryptDecrypt = require('./encryptDecrypt');

const omitHash = (user) => {
  const { password, ...userwithouthash } = user;
  return userwithouthash;
};

module.exports = {
  login: async (params, res) => {
    const { email, password } = params;

    const user = await db.User.scope('withPassword').findOne({
      where: { email },
    }).catch((err) => {
      res.statusCode = 500;
      throw new Error(err);
    });

    if (!user || !(await bcrypt.compare(password, user.password))) {
      res.statusCode = 401;
      throw new Error('Username or password is incorrect');
    }

    const token = jwt.sign({ sub: user.id }, process.env.SECRET, {
      expiresIn: '7d',
    });

    res.status(200).json({ ...omitHash(user.get()), token });
  },

  signup: async (params, res) => {
    if (await db.User.findOne({ where: { email: params.email } })) {
      res.statusCode = 409;
      throw new Error(`email "${params.email}" is already registered!`);
    }

    if (params.password) {
      params.password = await bcrypt.hash(params.password, 10);
    }

    const user = await db.User.create(params)
      .catch((err) => {
        res.statusCode = 500;
        throw new Error(err);
      });

    const token = jwt.sign({ sub: user.id }, process.env.SECRET, {
      expiresIn: '7d',
    });

    await db.Profile.create({
      name: '',
      email: params.email,
      UserId: user.id,
      coins: 0
    }).catch((err) => {
      res.statusCode = 500;
      throw new Error(err);
    });

    res.status(200).json({ ...omitHash(user.get()), token });
  },

  getProfile: async (req, res) => {
    try {
      const userId = req.user.id;

      const userProfile = await db.Profile.findOne({
        where: {
          UserId: userId
        },
        attributes: [
          'id',
          'email',
          'authCode',
          'UserId',
          'name',
          'phoneNumber',
          'reminders',
          'coins'
        ]
      });

      const duplicate = { ...userProfile.dataValues };

      if (userProfile.authCode === null) {
        res.status(200).json(userProfile);
      } else {
        duplicate.authCode = await encryptDecrypt.decrypt(
          userProfile.authCode
        );
        res.status(200).json(duplicate);
      }
    } catch (err) {
      res.statusCode = 500;
      throw new Error(err);
    }
  },

  editProfile: async (req, res) => {
    try {
      const userId = req.user.id;

      const userProfile = await db.Profile.findOne({
        where: {
          UserId: userId
        },
        attributes: [
          'id',
          'email',
          'authCode',
          'UserId',
          'name',
          'phoneNumber',
          'reminders',
          'coins'
        ]
      });

      if (!userProfile) {
        res.statusCode = 404;
        throw new Error('Profile not found');
      }

      if (req.body.authCode) {
        req.body.authCode = await encryptDecrypt.encrypt(req.body.authCode);
      }

      await userProfile.update(req.body);

      const duplicate = { ...userProfile.dataValues };

      if (duplicate.authCode) {
        duplicate.authCode = await encryptDecrypt.decrypt(
          duplicate.authCode
        );
      }

      res.status(200).json(duplicate);
    } catch (err) {
      res.statusCode = 500;
      throw new Error(err);
    }
  }
};
