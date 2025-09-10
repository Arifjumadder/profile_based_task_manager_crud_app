
require("dotenv").config();
const express = require("express");
const mysql = require("mysql2/promise");
const app = express();


app.use(express.json());

const PORT = process.env.PORT || 3000;


const dbHost = process.env.DB_HOST;
const dbPort = process.env.DB_PORT;
const dbUser = process.env.DB_USER;
const dbPassword = process.env.DB_PASSWORD;
const dbName = process.env.DB_NAME;


const jwtSecret = process.env.JWT_SECRET;
const jwtExpiresIn = process.env.JWT_EXPIRES_IN;
const saltRounds = parseInt(process.env.SALT_ROUNDS);


const smtpHost = process.env.SMTP_HOST;
const smtpPort = process.env.SMTP_PORT;
const smtpUser = process.env.SMTP_USER;
const smtpPass = process.env.SMTP_PASS;
const fromEmail = process.env.FROM_EMAIL;


let db;
async function initDB() {
  try {
    db = await mysql.createConnection({
      host: dbHost,
      port: dbPort,
      user: dbUser,
      password: dbPassword,
      database: dbName,
    });
    console.log(" Connected to MySQL Database");
  } catch (err) {
    console.error(" Database connection failed:", err.message);
    process.exit(1); 
  }
}
initDB();


const authRoutes = require("./routes/auth");
const taskRoutes = require("./routes/tasks");


app.use("/auth", authRoutes);
app.use("/tasks", taskRoutes);


app.get("/", (req, res) => {
  res.json({ message: " Profile-Based Task Manager API is running!" });
});


app.listen(PORT, () => {
  console.log(` Server running on http://localhost:${PORT}`);
});

module.exports = {
  app,
  db,
  jwtSecret,
  jwtExpiresIn,
  saltRounds,
  smtpHost,
  smtpPort,
  smtpUser,
  smtpPass,
  fromEmail,
};
