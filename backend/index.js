// index.js
const express = require('express');
const mysql = require('mysql2/promise');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');

const app = express();
app.use(cors());
app.use(express.json());

const JWT_SECRET = "huzzgoon6767"; // In production, keep this in a .env file!

const pool = mysql.createPool({
    host: 'localhost',
    user: 'root', 
    password: 'server123', 
    database: 'minishop'
});

// ==========================================
// 1. AUTHENTICATION & MIDDLEWARE
// ==========================================

// Register a new user
app.post('/api/register', async (req, res) => {
    const { name, email, password, role } = req.body;
    try {
        const hashedPassword = await bcrypt.hash(password, 10);
        await pool.query('INSERT INTO users (name, email, password, role) VALUES (?, ?, ?, ?)', 
        [name, email, hashedPassword, role || 'user']);
        res.status(201).json({ message: 'User registered successfully!' });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// Login
app.post('/api/login', async (req, res) => {
    const { email, password } = req.body;
    try {
        const [users] = await pool.query('SELECT * FROM users WHERE email = ?', [email]);
        if (users.length === 0) return res.status(404).json({ error: 'User not found' });

        const user = users[0];
        const validPassword = await bcrypt.compare(password, user.password);
        if (!validPassword) return res.status(401).json({ error: 'Invalid password' });

        // Generate Token
        const token = jwt.sign({ id: user.id, role: user.role }, JWT_SECRET, { expiresIn: '1h' });
        
        // Send token AND user info to frontend
        res.json({ token, user: { id: user.id, name: user.name, role: user.role } });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// Security Middleware: Checks if user is logged in
const authenticateToken = (req, res, next) => {
    const token = req.headers['authorization']?.split(' ')[1];
    if (!token) return res.status(401).json({ error: 'Access denied. No token provided.' });

    jwt.verify(token, JWT_SECRET, (err, user) => {
        if (err) return res.status(403).json({ error: 'Invalid token.' });
        req.user = user; 
        next();
    });
};

// Security Middleware: Checks if user is an Admin
const isAdmin = (req, res, next) => {
    if (req.user.role !== 'admin') {
        return res.status(403).json({ error: 'Access denied. Admins only.' });
    }
    next();
};

// ==========================================
// 2. PROTECTED ROUTES (Admins Only)
// ==========================================

// ONLY Admins can add categories
app.post('/api/categories', authenticateToken, isAdmin, async (req, res) => {
    const { name } = req.body;
    if (!name) return res.status(400).json({ error: "Category name required." });
    try {
        await pool.query('INSERT INTO categories (name) VALUES (?)', [name]);
        res.status(201).json({ message: "Category added" });
    } catch (err) { res.status(500).json({ error: err.message }); }
});

// ONLY Admins can add products
app.post('/api/products', authenticateToken, isAdmin, async (req, res) => {
    const { name, price, stock, category_id } = req.body;
    if (price < 0 || stock < 0) return res.status(400).json({ error: "Cannot be negative." });
    try {
        await pool.query('INSERT INTO products (name, price, stock, category_id) VALUES (?, ?, ?, ?)', [name, price, stock, category_id]);
        res.status(201).json({ message: "Product added" });
    } catch (err) { res.status(500).json({ error: err.message }); }
});

// ==========================================
// 3. PUBLIC ROUTES (Anyone can view)
// ==========================================
app.get('/api/products', async (req, res) => {
    try {
        const [rows] = await pool.query('SELECT * FROM products');
        res.json(rows);
    } catch (err) { res.status(500).json({ error: err.message }); }
});

app.get('/api/products/:id', async (req, res) => {
    try {
        const [rows] = await pool.query('SELECT * FROM products WHERE id = ?', [req.params.id]);
        res.json(rows[0]);
    } catch (err) { res.status(500).json({ error: err.message }); }
});

app.get('/api/categories', async (req, res) => {
    try {
        const [rows] = await pool.query('SELECT * FROM categories');
        res.json(rows);
    } catch (err) { res.status(500).json({ error: err.message }); }
});

// ==========================================
// 4. CART CHECKOUT & ORDER HISTORY
// ==========================================

// Process full shopping cart
app.post('/api/cart-buy', authenticateToken, async (req, res) => {
    const { items } = req.body; 
    const user_id = req.user.id;

    try {
        const connection = await pool.getConnection();
        await connection.beginTransaction();

        // 1. Verify stock for ALL items before doing anything
        for (let item of items) {
            const [pData] = await connection.query('SELECT stock FROM products WHERE id = ?', [item.id]);
            if (pData[0].stock < item.quantity) {
                await connection.release();
                return res.status(400).json({ error: `Not enough stock for ${item.name}` });
            }
        }

        // 2. Create the main Order record
        const [orderResult] = await connection.query('INSERT INTO orders (user_id) VALUES (?)', [user_id]);
        const orderId = orderResult.insertId;

        // 3. Insert all items into order_items
        for (let item of items) {
            await connection.query(
                'INSERT INTO order_items (order_id, product_id, quantity, price) VALUES (?, ?, ?, ?)',
                [orderId, item.id, item.quantity, item.price]
            );
        }

        await connection.commit();
        connection.release();
        res.json({ message: 'Checkout successful!' });
    } catch (err) { res.status(500).json({ error: err.message }); }
});

// Fetch Order History for the logged-in user
app.get('/api/orders', authenticateToken, async (req, res) => {
    try {
        const [orders] = await pool.query('SELECT * FROM orders WHERE user_id = ? ORDER BY order_date DESC', [req.user.id]);
        
        for (let order of orders) {
            const [items] = await pool.query(`
                SELECT oi.quantity, oi.price, p.name 
                FROM order_items oi 
                JOIN products p ON oi.product_id = p.id 
                WHERE oi.order_id = ?
            `, [order.id]);
            order.items = items;
        }
        res.json(orders);
    } catch (err) { res.status(500).json({ error: err.message }); }
});

// Start the server
app.listen(5000, () => console.log('Secure Server running on port 5000'));