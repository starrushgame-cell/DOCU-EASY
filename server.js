
const express = require("express");
const path = require("path");
const bcrypt = require("bcryptjs");
const { MongoClient } = require("mongodb");
const { rateLimit } = require("express-rate-limit");

require("dotenv").config();

const app = express();
const PORT = process.env.PORT || 3000;

app.set("trust proxy", 1);

app.use(express.json({ limit: "15mb" }));
app.use(express.urlencoded({ extended: true, limit: "15mb" }));

app.use(express.static(path.join(__dirname, "public")));

// MongoDB
const client = new MongoClient(process.env.MONGODB_URI);

let db;
let users;
let securityLogs;

const LOCK_LIMIT = 5;
const LOCK_TIME = 15 * 60 * 1000;

// General login rate limit
const loginLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    limit: 30,
    standardHeaders: "draft-8",
    legacyHeaders: false,
    message: {
        success: false,
        message: "Too many requests. Try again later."
    }
});

// Health check
app.get("/health", (req, res) => {
    res.json({
        success: true,
        message: "Render USER SERVER is running",
        database: db ? "connected" : "disconnected"
    });
});

// Safe user response
function safeUser(user) {
    return {
        id: user._id.toString(),
        name: user.name,
        number: user.number,
        gmail: user.gmail,
        photo: user.photo || "",
        createdAt: user.createdAt
    };
}

// Security log
async function logSecurity(data) {
    try {
        await securityLogs.insertOne({
            ...data,
            createdAt: new Date()
        });
    } catch (error) {
        console.error("Security log error:", error.message);
    }
}

// REGISTER
app.post("/api/register", async (req, res) => {
    try {
        const {
            name,
            number,
            gmail,
            password,
            Password,
            photo,
            Photo
        } = req.body;

        const finalPassword = password || Password;
        const finalPhoto = photo || Photo || "";

        if (!name || !number || !gmail || !finalPassword) {
            return res.status(400).json({
                success: false,
                message: "All required fields must be filled."
            });
        }

        if (String(finalPassword).length < 6) {
            return res.status(400).json({
                success: false,
                message: "Password must be at least 6 characters."
            });
        }

        const cleanNumber = String(number).trim();
        const cleanGmail = String(gmail).trim().toLowerCase();

        const existing = await users.findOne({
            $or: [
                { number: cleanNumber },
                { gmail: cleanGmail }
            ]
        });

        if (existing) {
            return res.status(409).json({
                success: false,
                message: "Number or Gmail already registered."
            });
        }

        const hashedPassword = await bcrypt.hash(
            String(finalPassword),
            12
        );

        const newUser = {
            name: String(name).trim(),
            number: cleanNumber,
            gmail: cleanGmail,
            password: hashedPassword,
            photo: finalPhoto,
            failedAttempts: 0,
            lockUntil: null,
            createdAt: new Date()
        };

        const result = await users.insertOne(newUser);

        await logSecurity({
            event: "REGISTER_SUCCESS",
            userId: result.insertedId.toString(),
            ip: req.ip,
            userAgent: req.get("user-agent") || ""
        });

        return res.status(201).json({
            success: true,
            message: "Registration successful.",
            user: safeUser({
                ...newUser,
                _id: result.insertedId
            })
        });

    } catch (error) {
        console.error("Register error:", error);

        res.status(500).json({
            success: false,
            message: "Registration failed."
        });
    }
});

// LOGIN
app.post("/api/login", loginLimiter, async (req, res) => {
    try {
        const { identifier, number, gmail, password, Password } = req.body;

        const loginValue = String(
            identifier || number || gmail || ""
        ).trim();

        const loginPassword = password || Password;

        if (!loginValue || !loginPassword) {
            return res.status(400).json({
                success: false,
                message: "Enter your login details."
            });
        }

        const normalized = loginValue.toLowerCase();

        const user = await users.findOne({
            $or: [
                { number: loginValue },
                { gmail: normalized }
            ]
        });

        const ip = req.ip;
        const userAgent = req.get("user-agent") || "";

        // Unknown account
        if (!user) {
            await logSecurity({
                event: "LOGIN_FAILED_UNKNOWN_ACCOUNT",
                identifier: loginValue,
                ip,
                userAgent
            });

            return res.status(401).json({
                success: false,
                message: "Invalid login details."
            });
        }

        // Account lock check
        if (user.lockUntil && new Date(user.lockUntil) > new Date()) {
            await logSecurity({
                event: "LOGIN_BLOCKED",
                userId: user._id.toString(),
                ip,
                userAgent,
                lockUntil: user.lockUntil
            });

            return res.status(423).json({
                success: false,
                message: "Account temporarily locked. Try again later.",
                lockUntil: user.lockUntil
            });
        }

        // Verify password
        const validPassword = await bcrypt.compare(
            String(loginPassword),
            user.password
        );

        if (!validPassword) {
            const attempts = (user.failedAttempts || 0) + 1;

            const update = {
                failedAttempts: attempts
            };

            if (attempts >= LOCK_LIMIT) {
                update.failedAttempts = 0;
                update.lockUntil = new Date(Date.now() + LOCK_TIME);
            }

            await users.updateOne(
                { _id: user._id },
                { $set: update }
            );

            await logSecurity({
                event: "LOGIN_FAILED",
                userId: user._id.toString(),
                ip,
                userAgent,
                attempts,
                locked: attempts >= LOCK_LIMIT
            });

            return res.status(401).json({
                success: false,
                message: attempts >= LOCK_LIMIT
                    ? "Too many failed attempts. Account locked for 15 minutes."
                    : "Invalid login details.",
                attemptsRemaining: Math.max(0, LOCK_LIMIT - attempts)
            });
        }

        // Successful login: reset failures
        await users.updateOne(
            { _id: user._id },
            {
                $set: {
                    failedAttempts: 0,
                    lockUntil: null,
                    lastLogin: new Date()
                }
            }
        );

        await logSecurity({
            event: "LOGIN_SUCCESS",
            userId: user._id.toString(),
            ip,
            userAgent
        });

        return res.json({
            success: true,
            message: "Login successful.",
            user: safeUser(user)
        });

    } catch (error) {
        console.error("Login error:", error);

        res.status(500).json({
            success: false,
            message: "Login failed. Please try again."
        });
    }
});

// Frontend fallback
app.get(/.*/, (req, res) => {
    res.sendFile(path.join(__dirname, "public", "index.html"));
});

// Start server after MongoDB connection
async function startServer() {
    try {
        if (!process.env.MONGODB_URI) {
            throw new Error("MONGODB_URI is missing.");
        }

        const dbName = process.env.DB_NAME || "docu_easy";

        await client.connect();

        db = client.db(dbName);
        users = db.collection("users");
        securityLogs = db.collection("security_logs");

        // Prevent duplicate Gmail and number
        await users.createIndex(
            { gmail: 1 },
            { unique: true, name: "unique_gmail" }
        );

        await users.createIndex(
            { number: 1 },
            { unique: true, name: "unique_number" }
        );

        console.log("MongoDB connected:", dbName);

        app.listen(PORT, () => {
            console.log(`USER SERVER running on port ${PORT}`);
        });

    } catch (error) {
        console.error("SERVER START ERROR:", error);
        process.exit(1);
    }
}

startServer();
