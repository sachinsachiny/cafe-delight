import express from "express";
import dotenv from "dotenv";
import mysql from "mysql2/promise";
import bcrypt from "bcryptjs";
import jwt from "jsonwebtoken";
import cors from "cors";

dotenv.config();

const app = express();
app.use(cors());
app.use(express.json());

// Database connection pool
const pool = mysql.createPool({
  host: process.env.DB_HOST,
  user: process.env.DB_USER,
  password: process.env.DB_PASSWORD,
  database: process.env.DB_NAME,
  waitForConnections: true,
  connectionLimit: 10,
  queueLimit: 0
});

// Root route (VERY IMPORTANT)
app.get("/", (req, res) => {
  res.send("Cafe Delight Backend is running 🚀");
});

// JWT middleware
const authenticateToken = (req, res, next) => {
  const authHeader = req.headers["authorization"];
  if (!authHeader) return res.status(401).json({ message: "No token provided" });

  const token = authHeader.split(" ")[1];
  if (!token) return res.status(401).json({ message: "Invalid token format" });

  jwt.verify(token, process.env.JWT_SECRET, (err, user) => {
    if (err) return res.status(403).json({ message: "Invalid token" });
    req.user = user;
    next();
  });
};

// -------- USER ROUTES --------

// Register
app.post("/api/register", async (req, res) => {
  const { username, email, password, phone } = req.body;
  if (!username || !email || !password || !phone)
    return res.status(400).json({ message: "All fields required" });

  try {
    const hashedPassword = await bcrypt.hash(password, 10);
    await pool.query(
      "INSERT INTO users (username, email, phone, password) VALUES (?, ?, ?, ?)",
      [username, email, phone, hashedPassword]
    );
    res.status(201).json({ message: "User registered successfully" });
  } catch (error) {
    if (error.code === "ER_DUP_ENTRY")
      return res.status(409).json({ message: "Email already registered" });
    console.error(error);
    res.status(500).json({ message: "Server error" });
  }
});

// Login
app.post("/api/login", async (req, res) => {
  const { email, password } = req.body;
  if (!email || !password)
    return res.status(400).json({ message: "Email and password required" });

  try {
    const [rows] = await pool.query("SELECT * FROM users WHERE email = ?", [email]);
    if (rows.length === 0)
      return res.status(401).json({ message: "Invalid credentials" });

    const user = rows[0];
    const valid = await bcrypt.compare(password, user.password);
    if (!valid)
      return res.status(401).json({ message: "Invalid credentials" });

    const token = jwt.sign(
      { id: user.id, username: user.username, email: user.email },
      process.env.JWT_SECRET,
      { expiresIn: "12h" }
    );

    res.json({ token });
  } catch (error) {
    console.error(error);
    res.status(500).json({ message: "Server error" });
  }
});

// Profile
app.get("/api/profile", authenticateToken, async (req, res) => {
  try {
    const [rows] = await pool.query(
      "SELECT id, username, email, phone FROM users WHERE id = ?",
      [req.user.id]
    );
    if (rows.length === 0)
      return res.status(404).json({ message: "User not found" });
    res.json(rows[0]);
  } catch (error) {
    console.error(error);
    res.status(500).json({ message: "Server error" });
  }
});

// -------- MENU --------
app.get("/api/menu", async (req, res) => {
  try {
    const [rows] = await pool.query("SELECT * FROM menu_items");
    res.json(rows);
  } catch (error) {
    console.error(error);
    res.status(500).json({ message: "Server error" });
  }
});

// -------- ORDERS --------
app.post("/api/orders", authenticateToken, async (req, res) => {
  const { items, payment_method } = req.body;
  if (!items || !payment_method || !Array.isArray(items) || items.length === 0)
    return res.status(400).json({ message: "Invalid order data" });

  try {
    let totalAmount = 0;
    items.forEach(i => totalAmount += i.price * i.quantity);

    const [orderResult] = await pool.query(
      "INSERT INTO orders (user_id, total, payment_method) VALUES (?, ?, ?)",
      [req.user.id, totalAmount, payment_method]
    );

    const orderId = orderResult.insertId;
    const orderItemsData = items.map(i => [orderId, i.id, i.quantity, i.price]);

    await pool.query(
      "INSERT INTO order_items (order_id, menu_item_id, quantity, price) VALUES ?",
      [orderItemsData]
    );

    res.status(201).json({ message: "Order placed successfully", orderId });
  } catch (error) {
    console.error(error);
    res.status(500).json({ message: "Server error" });
  }
});

// -------- REVIEWS --------
app.post("/api/reviews", authenticateToken, async (req, res) => {
  const { menu_item_id, rating, comment } = req.body;
  if (!menu_item_id || rating < 1 || rating > 5)
    return res.status(400).json({ message: "Invalid review data" });

  try {
    await pool.query(
      "INSERT INTO reviews (user_id, menu_item_id, rating, comment) VALUES (?, ?, ?, ?)",
      [req.user.id, menu_item_id, rating, comment || null]
    );
    res.status(201).json({ message: "Review added" });
  } catch (error) {
    console.error(error);
    res.status(500).json({ message: "Server error" });
  }
});

app.get("/api/menu/:id/reviews", async (req, res) => {
  try {
    const [reviews] = await pool.query(
      `SELECT r.id, r.rating, r.comment, r.created_at, u.username
       FROM reviews r
       JOIN users u ON r.user_id = u.id
       WHERE r.menu_item_id = ?`,
      [req.params.id]
    );
    res.json(reviews);
  } catch (error) {
    console.error(error);
    res.status(500).json({ message: "Server error" });
  }
});

// 404
app.use((req, res) => {
  res.status(404).json({ message: "Endpoint not found" });
});

// Start server
const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log(`Cafe Delight Backend running on port ${PORT}`);
});
