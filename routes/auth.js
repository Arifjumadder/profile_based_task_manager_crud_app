
const express = require('express');
const router = express.Router();
const pool = require('../db');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const { body, validationResult } = require('express-validator');
const { v4: uuidv4 } = require('uuid');
const { sendMail } = require('../utils/mailer');
const logger = require('../utils/logger');

require('dotenv').config();
const JWT_SECRET = process.env.JWT_SECRET || 'replace_with_strong_secret';
const JWT_EXPIRES_IN = process.env.JWT_EXPIRES_IN || '2h';
const SALT_ROUNDS = parseInt(process.env.SALT_ROUNDS || '10');

// Register
router.post('/register',
  body('username').isLength({ min: 3 }).withMessage('username must be at least 3 chars'),
  body('email').isEmail().withMessage('invalid email'),
  body('password').isLength({ min: 6 }).withMessage('password min 6 chars'),
  async (req, res, next) => {
    const errors = validationResult(req);
    if (!errors.isEmpty()) return res.status(400).json({ errors: errors.array() });

    const { username, email, password, role } = req.body;
    const userRole = role === 'admin' ? 'admin' : 'user';
    try {
      const conn = await pool.getConnection();
      try {
        const [exists] = await conn.query('SELECT id FROM users WHERE username = ? OR email = ? LIMIT 1', [username, email]);
        if (exists.length) return res.status(400).json({ error: 'Username or email already exists' });

        const hashed = await bcrypt.hash(password, SALT_ROUNDS);
        const verifyToken = uuidv4();

        const [result] = await conn.query(
          'INSERT INTO users (username, email, password, role, verify_token) VALUES (?, ?, ?, ?, ?)',
          [username, email, hashed, userRole, verifyToken]
        );

        const userId = result.insertId;

       
        const verifyLink = `http://localhost:${process.env.PORT || 3000}/auth/verify-email?token=${verifyToken}`;
        try {
          await sendMail(email, 'Verify your account', `<p>Click <a href="${verifyLink}">here</a> to verify your email.</p>`);
        } catch (mailErr) {
          logger.warn(`Failed to send verification email: ${mailErr.message || mailErr}`);
        }

        res.status(201).json({ id: userId, username, email, role: userRole, verifyToken });
      } finally {
        conn.release();
      }
    } catch (err) {
      next(err);
    }
  }
);

// Verify email
router.post('/verify-email', body('token').notEmpty().withMessage('token required'), async (req, res, next) => {
  const { token } = req.body;
  try {
    const conn = await pool.getConnection();
    try {
      const [rows] = await conn.query('SELECT id FROM users WHERE verify_token = ? LIMIT 1', [token]);
      if (!rows.length) return res.status(400).json({ error: 'Invalid verification token' });
      await conn.query('UPDATE users SET email_verified = 1, verify_token = NULL WHERE id = ?', [rows[0].id]);
      res.json({ message: 'Email verified' });
    } finally {
      conn.release();
    }
  } catch (err) {
    next(err);
  }
});

// Login
router.post('/login',
  body('email').isEmail(),
  body('password').notEmpty(),
  async (req, res, next) => {
    const errors = validationResult(req);
    if (!errors.isEmpty()) return res.status(400).json({ errors: errors.array() });

    const { email, password } = req.body;
    try {
      const conn = await pool.getConnection();
      try {
        const [rows] = await conn.query('SELECT id, username, email, password, role, email_verified FROM users WHERE email = ? LIMIT 1', [email]);
        if (!rows.length) return res.status(400).json({ error: 'Invalid credentials' });

        const user = rows[0];
        const match = await bcrypt.compare(password, user.password);
        if (!match) return res.status(400).json({ error: 'Invalid credentials' });


        const token = jwt.sign({ userId: user.id, role: user.role }, JWT_SECRET, { expiresIn: JWT_EXPIRES_IN });
        res.json({ token, user: { id: user.id, username: user.username, email: user.email, role: user.role } });
      } finally {
        conn.release();
      }
    } catch (err) {
      next(err);
    }
  }
);

// request  password reset 
router.post('/request-password-reset', body('email').isEmail(), async (req, res, next) => {
  const { email } = req.body;
  try {
    const conn = await pool.getConnection();
    try {
      const [rows] = await conn.query('SELECT id FROM users WHERE email = ? LIMIT 1', [email]);
      if (!rows.length) return res.status(400).json({ error: 'No user with that email' });

      const resetToken = uuidv4();
      const expireAt = new Date(Date.now() + 1000 * 60 * 60); 

      await conn.query('UPDATE users SET reset_token = ?, reset_expires = ? WHERE id = ?', [resetToken, expireAt, rows[0].id]);

      const resetLink = `http://localhost:${process.env.PORT || 3000}/auth/reset-password?token=${resetToken}`;
      try {
        await sendMail(email, 'Password Reset', `<p>Click <a href="${resetLink}">here</a> to reset your password. Link valid for 1 hour.</p>`);
      } catch (mailErr) {
        logger.warn(`Failed to send reset email: ${mailErr.message || mailErr}`);
      }

      
      res.json({ message: 'Password reset token generated (also emailed if SMTP configured)', resetToken, expiresAt: expireAt });
    } finally {
      conn.release();
    }
  } catch (err) {
    next(err);
  }
});

// Reset password using token
router.post('/reset-password',
  body('token').notEmpty(),
  body('password').isLength({ min: 6 }),
  async (req, res, next) => {
    const { token, password } = req.body;
    try {
      const conn = await pool.getConnection();
      try {
        const [rows] = await conn.query('SELECT id, reset_expires FROM users WHERE reset_token = ? LIMIT 1', [token]);
        if (!rows.length) return res.status(400).json({ error: 'Invalid reset token' });

        const row = rows[0];
        if (!row.reset_expires || new Date(row.reset_expires) < new Date()) {
          return res.status(400).json({ error: 'Reset token expired' });
        }

        const hashed = await bcrypt.hash(password, parseInt(process.env.SALT_ROUNDS || '10'));
        await conn.query('UPDATE users SET password = ?, reset_token = NULL, reset_expires = NULL WHERE id = ?', [hashed, row.id]);
        res.json({ message: 'Password reset successful' });
      } finally {
        conn.release();
      }
    } catch (err) {
      next(err);
    }
  }
);

module.exports = router;
