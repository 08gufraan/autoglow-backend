const express = require('express');
const sqlite3 = require('sqlite3').verbose();
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const nodemailer = require('nodemailer');
const path = require('path');
const cors = require('cors');

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = 'autoglow_secret_key_2024_super_secure';

// Middleware
app.use(express.json());
// Serve static files from 'public' directory
app.use(express.static(path.join(__dirname, 'public')));
app.use(cors());

// Initialize SQLite Database
const db = new sqlite3.Database('autoglow.db', (err) => {
    if (err) {
        console.error("Error opening database", err.message);
    } else {
        console.log("Connected to the autoglow SQLite database.");
    }
});

// Create tables
db.serialize(() => {
    // Users table with status
    db.run(`CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        email TEXT UNIQUE NOT NULL,
        phone TEXT NOT NULL,
        password TEXT NOT NULL,
        role TEXT DEFAULT 'user',
        status TEXT DEFAULT 'active',
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )`);

    // OTP table
    db.run(`CREATE TABLE IF NOT EXISTS otps (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        email TEXT NOT NULL,
        otp TEXT NOT NULL,
        expires_at DATETIME NOT NULL,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )`);

    // Services table
    db.run(`CREATE TABLE IF NOT EXISTS services (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        vehicle_type TEXT NOT NULL,
        service_name TEXT NOT NULL,
        description TEXT,
        duration INTEGER NOT NULL,
        price REAL NOT NULL,
        status TEXT DEFAULT 'active',
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )`);

    // Bookings table
    db.run(`CREATE TABLE IF NOT EXISTS bookings (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        booking_id TEXT UNIQUE NOT NULL,
        user_id INTEGER NOT NULL,
        vehicle_type TEXT NOT NULL,
        service_type TEXT NOT NULL,
        booking_date TEXT NOT NULL,
        booking_time TEXT NOT NULL,
        pickup_location TEXT NOT NULL,
        total_price REAL NOT NULL,
        status TEXT DEFAULT 'pending',
        driver_id INTEGER,
        notes TEXT,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
        updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (user_id) REFERENCES users (id),
        FOREIGN KEY (driver_id) REFERENCES users (id)
    )`);

    // Insert default admin user if not exists
    db.get('SELECT * FROM users WHERE email = ?', ['admin@autoglow.com'], async (err, user) => {
        if (!user) {
            const hashedPassword = await bcrypt.hash('admin123', 10);
            db.run('INSERT INTO users (name, email, phone, password, role) VALUES (?, ?, ?, ?, ?)',
                ['Admin User', 'admin@autoglow.com', '9999999999', hashedPassword, 'admin']);
            console.log('Default admin user created: admin@autoglow.com / admin123');
        }
    });

    // Insert default services if not exists
    db.get('SELECT COUNT(*) as count FROM services', [], (err, result) => {
        if (result.count === 0) {
            const defaultServices = [
                ['car', 'Basic Wash', 'Exterior wash and dry', 30, 299],
                ['car', 'Premium Wash', 'Exterior wash, interior cleaning, and wax', 60, 499],
                ['car', 'Full Detail', 'Complete interior and exterior detailing', 120, 799],
                ['car', 'Ceramic Coating', 'Premium ceramic coating protection', 180, 1299],
                ['suv', 'Basic Wash', 'Exterior wash and dry', 45, 399],
                ['suv', 'Premium Wash', 'Exterior wash, interior cleaning, and wax', 75, 599],
                ['suv', 'Full Detail', 'Complete interior and exterior detailing', 150, 999],
                ['suv', 'Ceramic Coating', 'Premium ceramic coating protection', 210, 1599],
                ['motorcycle', 'Basic Wash', 'Exterior wash and dry', 20, 199],
                ['motorcycle', 'Premium Wash', 'Exterior wash, interior cleaning, and wax', 30, 299],
                ['motorcycle', 'Full Detail', 'Complete detailing', 60, 499],
                ['motorcycle', 'Ceramic Coating', 'Premium ceramic coating protection', 90, 799]
            ];
            const stmt = db.prepare('INSERT INTO services (vehicle_type, service_name, description, duration, price) VALUES (?, ?, ?, ?, ?)');
            defaultServices.forEach(service => stmt.run(service));
            stmt.finalize();
            console.log('Default services inserted');
        }
    });
});

// Email configuration (use your own credentials)
const transporter = nodemailer.createTransport({
    service: 'gmail',
    auth: {
        user: process.env.EMAIL_USER,   // set in Render/Heroku env settings
        pass: process.env.EMAIL_PASS   // Your Gmail App Password
    }
});

// Helper functions
const generateOTP = () => Math.floor(100000 + Math.random() * 900000).toString();
const generateBookingId = () => 'AG' + Math.floor(100000 + Math.random() * 900000).toString();

// Middleware to verify JWT token
const verifyToken = (req, res, next) => {
    const token = req.header('Authorization')?.replace('Bearer ', '');
    if (!token) return res.status(401).json({ success: false, message: 'Access denied. No token provided.' });
    try {
        req.user = jwt.verify(token, JWT_SECRET);
        next();
    } catch (error) {
        res.status(400).json({ success: false, message: 'Invalid token' });
    }
};

const verifyRole = (roles) => (req, res, next) => {
    db.get('SELECT role FROM users WHERE id = ?', [req.user.userId], (err, user) => {
        if (err || !user || !roles.includes(user.role)) {
            return res.status(403).json({ success: false, message: 'Forbidden: Insufficient permissions' });
        }
        next();
    });
};

// --- PUBLIC & AUTHENTICATION API ROUTES ---

// Send OTP
app.post('/api/send-otp', async (req, res) => {
    const { email } = req.body;
    if (!email) return res.status(400).json({ success: false, message: 'Email is required' });

    const otp = generateOTP();
    const expiresAt = new Date(Date.now() + 10 * 60 * 1000);

    db.run('DELETE FROM otps WHERE email = ?', [email], () => {
        db.run('INSERT INTO otps (email, otp, expires_at) VALUES (?, ?, ?)', [email, otp, expiresAt.toISOString()], async (err) => {
            if (err) return res.status(500).json({ success: false, message: 'Database error' });

            const mailOptions = {
                from: process.env.EMAIL_USER,
                to: email,
                subject: 'AutoGlow - Verification OTP',
                html: `<p>Your AutoGlow verification OTP is: <b>${otp}</b>. It is valid for 10 minutes.</p>`
            };

            try {
                await transporter.sendMail(mailOptions);
                res.json({ success: true, message: 'OTP sent successfully' });
            } catch (error) {
                console.error('Error sending OTP:', error);
                res.status(500).json({ success: false, message: 'Failed to send OTP' });
            }
        });
    });
});

// Register User (Customer)
app.post('/api/register', (req, res) => {
    const { name, email, phone, password, otp } = req.body;
    db.get('SELECT * FROM otps WHERE email = ? AND otp = ? AND expires_at > datetime("now")', [email, otp], async (err, otpRow) => {
        if (!otpRow) return res.status(400).json({ success: false, message: 'Invalid or expired OTP' });

        const hashedPassword = await bcrypt.hash(password, 10);
        db.run('INSERT INTO users (name, email, phone, password, role) VALUES (?, ?, ?, ?, ?)', [name, email, phone, hashedPassword, 'user'], function(err) {
            if (err) return res.status(400).json({ success: false, message: 'Email already registered.' });
            
            const token = jwt.sign({ userId: this.lastID, email, role: 'user' }, JWT_SECRET, { expiresIn: '30d' });
            res.json({ success: true, token, user: { id: this.lastID, name, email, role: 'user' } });
        });
    });
});

// Register Staff (Admin/Driver)
app.post('/api/staff/register', (req, res) => {
    const { name, email, phone, password, otp, role } = req.body;
    if (!['admin', 'driver'].includes(role)) {
        return res.status(400).json({ success: false, message: 'Invalid role specified.' });
    }

    db.get('SELECT * FROM otps WHERE email = ? AND otp = ? AND expires_at > datetime("now")', [email, otp], async (err, otpRow) => {
        if (!otpRow) return res.status(400).json({ success: false, message: 'Invalid or expired OTP' });
        
        const hashedPassword = await bcrypt.hash(password, 10);
        db.run('INSERT INTO users (name, email, phone, password, role) VALUES (?, ?, ?, ?, ?)', [name, email, phone, hashedPassword, role], function(err) {
            if (err) return res.status(400).json({ success: false, message: 'Email already registered.' });
            
            const token = jwt.sign({ userId: this.lastID, email, role }, JWT_SECRET, { expiresIn: '30d' });
            res.json({ success: true, token, user: { id: this.lastID, name, email, role } });
        });
    });
});

// Login (All roles)
app.post('/api/login', (req, res) => {
    const { email, password } = req.body;
    db.get('SELECT * FROM users WHERE email = ?', [email], async (err, user) => {
        if (!user || !(await bcrypt.compare(password, user.password))) {
            return res.status(400).json({ success: false, message: 'Invalid credentials' });
        }
        
        const token = jwt.sign({ userId: user.id, email: user.email, role: user.role }, JWT_SECRET, { expiresIn: '30d' });
        res.json({ success: true, token, user: { id: user.id, name: user.name, email: user.email, phone: user.phone, role: user.role } });
    });
});


// --- CUSTOMER-FACING API ROUTES ---

// Get service prices
app.get('/api/service-prices', (req, res) => {
    db.all('SELECT * FROM services WHERE status = "active"', [], (err, services) => {
        if (err) return res.status(500).json({ success: false, message: 'Error fetching services' });
        const prices = {};
        services.forEach(s => {
            if (!prices[s.vehicle_type]) prices[s.vehicle_type] = {};
            prices[s.vehicle_type][s.service_name] = s.price;
        });
        res.json({ success: true, prices });
    });
});

// Create a booking
app.post('/api/bookings', verifyToken, (req, res) => {
    const { vehicleType, serviceType, bookingDate, bookingTime, pickupLocation } = req.body;
    db.get('SELECT price FROM services WHERE vehicle_type = ? AND service_name = ?', [vehicleType, serviceType], (err, service) => {
        if (!service) return res.status(400).json({ success: false, message: 'Invalid service selected.' });
        
        const bookingId = generateBookingId();
        db.run(`INSERT INTO bookings (booking_id, user_id, vehicle_type, service_type, booking_date, booking_time, pickup_location, total_price) 
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
            [bookingId, req.user.userId, vehicleType, serviceType, bookingDate, bookingTime, pickupLocation, service.price],
            (err) => {
                if (err) return res.status(500).json({ success: false, message: 'Booking failed.' });
                res.json({ success: true, bookingId });
            });
    });
});

// Get user's own booking history
app.get('/api/bookings', verifyToken, (req, res) => {
    db.all('SELECT * FROM bookings WHERE user_id = ? ORDER BY created_at DESC', [req.user.userId], (err, bookings) => {
        if (err) return res.status(500).json({ success: false, message: 'Failed to fetch bookings.' });
        res.json({ success: true, bookings });
    });
});


// --- ADMIN API ROUTES ---

// Get all users
app.get('/api/admin/users', verifyToken, verifyRole(['admin']), (req, res) => {
    db.all('SELECT id, name, email, phone, role, status, created_at FROM users ORDER BY created_at DESC', [], (err, users) => {
        res.json(users || []);
    });
});

// Get all bookings for admin view
app.get('/api/admin/bookings', verifyToken, verifyRole(['admin']), (req, res) => {
    db.all(`SELECT b.*, u.name as user_name, d.name as driver_name 
            FROM bookings b 
            JOIN users u ON b.user_id = u.id
            LEFT JOIN users d ON b.driver_id = d.id
            ORDER BY b.created_at DESC`, [], (err, bookings) => {
        res.json(bookings || []);
    });
});

// Export bookings to CSV
app.get('/api/admin/bookings/export', verifyToken, verifyRole(['admin']), (req, res) => {
    db.all(`SELECT b.booking_id, u.name as customer_name, b.vehicle_type, b.service_type, b.booking_date, b.booking_time, b.pickup_location, b.total_price, b.status, d.name as driver_name
            FROM bookings b
            JOIN users u ON b.user_id = u.id
            LEFT JOIN users d ON b.driver_id = d.id
            ORDER BY b.created_at DESC`, [], (err, rows) => {
        if (err) return res.status(500).send("Error fetching data");

        const headers = ["Booking ID", "Customer", "Vehicle", "Service", "Date", "Time", "Location", "Price", "Status", "Driver"];
        const csvData = [
            headers.join(','),
            ...rows.map(row => [
                `"${row.booking_id}"`, `"${row.customer_name}"`, `"${row.vehicle_type}"`, `"${row.service_type}"`,
                `"${row.booking_date}"`, `"${row.booking_time}"`, `"${(row.pickup_location || '').replace(/"/g, '""')}"`,
                row.total_price, `"${row.status}"`, `"${row.driver_name || 'N/A'}"`
            ].join(','))
        ].join('\n');
        
        res.header('Content-Type', 'text/csv');
        res.attachment('bookings.csv');
        res.send(csvData);
    });
});

// Admin update booking status
app.put('/api/admin/bookings/:id/status', verifyToken, verifyRole(['admin']), (req, res) => {
    db.run('UPDATE bookings SET status = ?, updated_at = datetime("now") WHERE id = ?', [req.body.status, req.params.id], function(err) {
        if (err || this.changes === 0) return res.status(400).json({ success: false, message: 'Update failed.' });
        res.json({ success: true });
    });
});

// Get all services
app.get('/api/admin/services', verifyToken, verifyRole(['admin']), (req, res) => {
    db.all('SELECT * FROM services ORDER BY vehicle_type, price', [], (err, services) => {
        res.json(services || []);
    });
});

// Add a new service
app.post('/api/admin/services', verifyToken, verifyRole(['admin']), (req, res) => {
    const { vehicle_type, service_name, description, duration, price } = req.body;
    db.run('INSERT INTO services (vehicle_type, service_name, description, duration, price) VALUES (?, ?, ?, ?, ?)',
        [vehicle_type, service_name, description, duration, price], function(err) {
        if (err) return res.status(500).json({ success: false, message: 'Failed to add service.' });
        res.json({ success: true, id: this.lastID });
    });
});

// Update a service
app.put('/api/admin/services/:id', verifyToken, verifyRole(['admin']), (req, res) => {
    const { vehicle_type, service_name, description, duration, price, status } = req.body;
    db.run(`UPDATE services SET vehicle_type=?, service_name=?, description=?, duration=?, price=?, status=? WHERE id=?`,
        [vehicle_type, service_name, description, duration, price, status, req.params.id], function(err) {
        if (err || this.changes === 0) return res.status(400).json({ success: false, message: 'Update failed.' });
        res.json({ success: true });
    });
});

// Delete a service
app.delete('/api/admin/services/:id', verifyToken, verifyRole(['admin']), (req, res) => {
    db.run('DELETE FROM services WHERE id = ?', [req.params.id], function(err) {
        if (err || this.changes === 0) return res.status(400).json({ success: false, message: 'Delete failed.' });
        res.json({ success: true });
    });
});


// --- DRIVER API ROUTES ---

// Get assigned/available bookings for driver
app.get('/api/driver/bookings', verifyToken, verifyRole(['driver', 'admin']), (req, res) => {
    // A driver can see bookings assigned to them OR pending bookings not yet assigned.
    db.all(`SELECT b.*, u.name as user_name, u.phone as user_phone 
            FROM bookings b JOIN users u ON b.user_id = u.id
            WHERE b.status != 'completed' AND (b.driver_id = ? OR b.driver_id IS NULL AND b.status = 'pending')
            ORDER BY b.booking_date, b.booking_time`, [req.user.userId], (err, bookings) => {
        if (err) return res.status(500).json({ success: false, message: 'DB Error' });
        res.json({ success: true, bookings: bookings || [] });
    });
});

// Driver updates booking status
app.put('/api/driver/booking-status', verifyToken, verifyRole(['driver', 'admin']), (req, res) => {
    const { booking_id, status, notes } = req.body;
    // Driver can only set to specific statuses and claims the job
    if (!['in-process', 'completed', 'cancelled'].includes(status)) {
        return res.status(400).json({ success: false, message: 'Invalid status for driver action.' });
    }
    db.run(`UPDATE bookings SET status = ?, notes = ?, driver_id = ?, updated_at = datetime("now") 
            WHERE booking_id = ?`, [status, notes, req.user.userId, booking_id], function(err) {
        if (err || this.changes === 0) return res.status(400).json({ success: false, message: 'Booking not found or update failed.' });
        res.json({ success: true, message: 'Booking status updated.' });
    });
});


// --- SERVE HTML FILES ---
// These specific routes ensure that navigating to /booking, /admin, etc., works correctly.
// This block MUST come AFTER your API routes and BEFORE the final catch-all route.

app.get('/', (req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

app.get('/booking', (req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'booking.html'));
});

app.get('/admin', (req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'admin.html'));
});

app.get('/adminlogin', (req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'adminlogin.html'));
});

app.get('/driver', (req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'driver.html'));
});

// Final catch-all for any other request - serves index.html for client-side routing.
// This is useful for single-page applications but can be removed if not needed.
app.get('*', (req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

// Start server
app.listen(PORT, () => {
    console.log(`AutoGlow server running on http://localhost:${PORT}`);
});