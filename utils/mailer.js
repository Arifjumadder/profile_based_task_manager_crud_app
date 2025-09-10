
const nodemailer = require('nodemailer');
require('dotenv').config();
const logger = require('./logger');

const transporter = nodemailer.createTransport({
  host: process.env.SMTP_HOST,
  port: Number(process.env.SMTP_PORT || 587),
  secure: Number(process.env.SMTP_PORT) === 465, 
  auth: {
    user: process.env.SMTP_USER,
    pass: process.env.SMTP_PASS
  }
});

// verify transport on startup 
transporter.verify().then(() => {
  logger.info('SMTP transporter verified');
}).catch((err) => {
  logger.warn('SMTP transporter verification failed: ' + (err.message || err));
});

async function sendMail(to, subject, html) {
  const info = await transporter.sendMail({
    from: process.env.FROM_EMAIL,
    to,
    subject,
    html
  });
  logger.info(`Email sent to ${to}, messageId: ${info.messageId}`);
  return info;
}

module.exports = { sendMail };
