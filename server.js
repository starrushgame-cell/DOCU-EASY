const express = require("express");
const path = require("path");
const crypto = require("crypto");
const bcrypt = require("bcryptjs");
const { MongoClient } = require("mongodb");
const { rateLimit } = require("express-rate-limit");

require("dotenv").config();

const app = express();
const PORT = process.env.PORT || 3000;

app.set("trust proxy", 1);

app.use(express.json({ limit: "15mb" }));
app.use(express.urlencoded({ extended: true, limit: "15mb" }));

app.use(express.static(path.join(__dirname, "public"), {
    index: false
}));

// ==========================================
// DATABASE CONFIGURATION
// ==========================================

if (!process.env.MONGODB_URI) {
    console.error("MONGODB_URI is missing.");
    process.exit(1);
}

const client = new MongoClient(process.env.MONGODB_URI);

const deleteClient = process.env.DELETE_MONGODB_URI
    ? new MongoClient(process.env.DELETE_MONGODB_URI, {
        family: 4,
        tls: true,
        serverSelectionTimeoutMS: 15000,
        connectTimeoutMS: 15000
    })
    : null;

let db;
let users;
let securityLogs;
let captchaTickets;

let deleteDb = null;
let deletedUsers = null;

// ==========================================
// SECURITY AND TIMING CONSTANTS
// ==========================================

const LOCK_LIMIT = 3;
const LOCK_TIME = 3 * 60 * 1000;

const ADMIN_REGISTRATION_WAIT = 24 * 60 * 60 * 1000;
const HOLD_ACCOUNT_TIME = 12 * 60 * 60 * 1000;

const MAX_ANDROID_PHOTO_LENGTH = 7 * 1024 * 1024;
const CAPTCHA_TICKET_LIFETIME = 3 * 60 * 1000;

const RECAPTCHA_HOSTNAME =
    process.env.RECAPTCHA_HOSTNAME || "docu-easy.onrender.com";

// ==========================================
// RATE LIMIT
// ==========================================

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

const registerLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    limit: 10,
    standardHeaders: "draft-8",
    legacyHeaders: false,
    message: {
        success: false,
        message: "Too many registration attempts. Try again later."
    }
});

const captchaLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    limit: 30,
    standardHeaders: "draft-8",
    legacyHeaders: false
});

// ==========================================
// HELPERS
// ==========================================

function validFlow(flow) {
    return flow === "login" || flow === "register";
}

function validState(state) {
    return (
        typeof state === "string" &&
        /^[a-zA-Z0-9_-]{20,100}$/.test(state)
    );
}

function escapeRegex(value) {
    return String(value).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function getIdentifier(user, fallback = "") {
    return (
        user?.gmail ||
        user?.number ||
        fallback ||
        "Unknown"
    );
}

function safeUser(user) {
    return {
        id: user._id.toString(),
        name: user.name,
        number: user.number,
        gmail: user.gmail,
        photo: user.photo || "",
        status: user.status || "ACTIVE",
        createdAt: user.createdAt
    };
}

function isAccountActive(user) {
    if (!user) return false;

    const blocked = String(user.blocked)
        .trim()
        .toLowerCase();

    const status = String(user.status || "")
        .trim()
        .toUpperCase();

    return blocked !== "true" && status === "ACTIVE";
}

function getTimedAccountInfo(user) {
    if (!user) return null;

    const status = String(user.status || "").toUpperCase();

    let startTime;
    let waitTime;

    if (status === "RE_ACCOUNT") {
        startTime = user.reAccountAt;
        waitTime = HOLD_ACCOUNT_TIME;
    } else if (status === "REGISTERED_ADMIN") {
        startTime = user.registeredAdminAt;
        waitTime = ADMIN_REGISTRATION_WAIT;
    } else {
        return null;
    }

    if (!startTime) {
        return {
            status,
            ready: false,
            remainingTime: null
        };
    }

    const startedAt = new Date(startTime).getTime();

    if (!Number.isFinite(startedAt)) {
        return {
            status,
            ready: false,
            remainingTime: null
        };
    }

    const remainingTime = Math.max(
        0,
        waitTime - (Date.now() - startedAt)
    );

    return {
        status,
        ready: remainingTime <= 0,
        remainingTime
    };
}

// ==========================================
// SECURITY LOG
// ==========================================

async function logSecurity(data = {}) {
    try {
        if (!securityLogs) {
            console.error("Security logs collection is not ready.");
            return;
        }

        await securityLogs.insertOne({
            event: data.event || "UNKNOWN",
            identifier: data.identifier || "Unknown",
            gmail: data.gmail || "",
            number: data.number || "",
            name: data.name || "",
            userId: String(data.userId || ""),
            ip: data.ip || "",
            userAgent: data.userAgent || "",
            message: data.message || "",
            attempts: data.attempts ?? null,
            locked: data.locked ?? false,
            createdAt: new Date()
        });

    } catch (error) {
        console.error("Security log error:", error.message);
    }
}

// ==========================================
// TIMED ACCOUNT ACTIVATION
// RE_ACCOUNT = 12 HOURS
// REGISTERED_ADMIN = 24 HOURS
// ACCOUNT_HOLD IS NOT INCLUDED
// ==========================================

async function activateTimedAccount(user) {
    if (!user) return false;

    const currentStatus = String(user.status || "")
        .trim()
        .toUpperCase();

    // ACCOUNT_HOLD can NEVER be auto-activated.
    if (currentStatus === "ACCOUNT_HOLD") {
        return false;
    }

    const info = getTimedAccountInfo(user);

    if (!info || !info.ready) {
        return false;
    }

    const status = info.status;

    // Only RE_ACCOUNT and REGISTERED_ADMIN are allowed here.
    if (
        status !== "RE_ACCOUNT" &&
        status !== "REGISTERED_ADMIN"
    ) {
        return false;
    }

    const blocked = String(user.blocked)
        .trim()
        .toLowerCase();

    if (
        blocked === "true" ||
        status === "BLOCKED"
    ) {
        return false;
    }

    const result = await users.updateOne(
        {
            _id: user._id,
            status,
            blocked: { $nin: [true, "true"] }
        },
        {
            $set: {
                status: "ACTIVE",
                activatedAt: new Date()
            }
        }
    );

    if (result.modifiedCount !== 1) {
        return false;
    }

    await logSecurity({
        event: status === "RE_ACCOUNT"
            ? "RE_ACCOUNT_AUTO_ACTIVATED"
            : "REGISTERED_ADMIN_AUTO_ACTIVATED",

        identifier: getIdentifier(user),
        gmail: user.gmail,
        number: user.number,
        name: user.name,
        userId: user._id,

        message: status === "RE_ACCOUNT"
            ? "RE_ACCOUNT automatically activated after 12 hours."
            : "REGISTERED_ADMIN automatically activated after 24 hours."
    });

    return true;
}
// ==========================================
// GOOGLE RECAPTCHA V2
// ==========================================

async function verifyCaptcha(token, ip) {
    const secret = process.env.RECAPTCHA_SECRET_KEY;

    if (!secret || !token || typeof token !== "string") {
        return {
            valid: false,
            reason: "MISSING_TOKEN_OR_SECRET"
        };
    }

    try {
        const response = await fetch(
            "https://www.google.com/recaptcha/api/siteverify",
            {
                method: "POST",
                headers: {
                    "Content-Type": "application/x-www-form-urlencoded"
                },
                body: new URLSearchParams({
                    secret,
                    response: token,
                    remoteip: ip || ""
                })
            }
        );

        if (!response.ok) {
            console.error("Google CAPTCHA HTTP error:", response.status);

            return {
                valid: false,
                reason: "GOOGLE_HTTP_ERROR"
            };
        }

        const result = await response.json();

        if (result.success !== true) {
            console.warn(
                "Google CAPTCHA rejected:",
                result["error-codes"] || []
            );

            return {
                valid: false,
                reason: "GOOGLE_VERIFICATION_FAILED"
            };
        }

        if (result.hostname !== RECAPTCHA_HOSTNAME) {
            console.warn(
                "CAPTCHA hostname mismatch:",
                result.hostname
            );

            return {
                valid: false,
                reason: "HOSTNAME_MISMATCH"
            };
        }

        return {
            valid: true,
            hostname: result.hostname
        };

    } catch (error) {
        console.error("CAPTCHA verification error:", error.message);

        return {
            valid: false,
            reason: "VERIFICATION_ERROR"
        };
    }
}

// ==========================================
// ANDROID CAPTCHA TICKET
// ==========================================

async function createCaptchaTicket(flow, state, ip) {
    const ticket = crypto.randomBytes(32).toString("hex");
    const now = new Date();

    await captchaTickets.insertOne({
        ticket,
        flow,
        state,
        ip: ip || "",
        createdAt: now,
        expiresAt: new Date(
            now.getTime() + CAPTCHA_TICKET_LIFETIME
        )
    });

    return ticket;
}

async function consumeCaptchaTicket(req, res, expectedFlow) {
    const ticket = req.body.captchaTicket;
    const state = req.body.captchaState;

    if (
        typeof ticket !== "string" ||
        !/^[a-f0-9]{64}$/.test(ticket) ||
        !validState(state)
    ) {
        res.status(403).json({
            success: false,
            message: "Security verification failed. Please try again."
        });

        return false;
    }

    try {
        const record = await captchaTickets.findOneAndDelete({
            ticket,
            flow: expectedFlow,
            state,
            expiresAt: { $gt: new Date() }
        });

        if (!record) {
            res.status(403).json({
                success: false,
                message: "CAPTCHA expired or already used. Please verify again."
            });

            return false;
        }

        return true;

    } catch (error) {
        console.error("CAPTCHA ticket error:", error.message);

        res.status(500).json({
            success: false,
            message: "Security verification error."
        });

        return false;
    }
}

// ==========================================
// ANDROID CAPTCHA PAGE
// ==========================================

app.get("/app-captcha", (req, res) => {
    const flow = String(req.query.flow || "");
    const state = String(req.query.state || "");

    if (!validFlow(flow) || !validState(state)) {
        return res.status(400).send("Invalid CAPTCHA request.");
    }

    res.setHeader("Cache-Control", "no-store");

    res.sendFile(
        path.join(__dirname, "public", "app-captcha.html")
    );
});

// ==========================================
// GOOGLE CAPTCHA SUCCESS
// ==========================================

app.post(
    "/api/app/captcha/verify",
    captchaLimiter,
    async (req, res) => {
        try {
            const { flow, state, captchaToken } = req.body;

            if (!validFlow(flow) || !validState(state)) {
                return res.status(400).json({
                    success: false,
                    message: "Invalid verification session."
                });
            }

            const result = await verifyCaptcha(
                captchaToken,
                req.ip
            );

            if (!result.valid) {
                await logSecurity({
                    event: "ANDROID_CAPTCHA_FAILED",
                    ip: req.ip,
                    userAgent: req.get("user-agent") || "",
                    message: result.reason
                });

                return res.status(403).json({
                    success: false,
                    message: "CAPTCHA verification failed. Please try again."
                });
            }

            const ticket = await createCaptchaTicket(
                flow,
                state,
                req.ip
            );

            return res.json({
                success: true,
                ticket,
                flow,
                state
            });

        } catch (error) {
            console.error("CAPTCHA ticket creation error:", error);

            return res.status(500).json({
                success: false,
                message: "Unable to complete verification."
            });
        }
    }
);

// ==========================================
// PHOTO VALIDATION
// ==========================================

function isValidAndroidPhoto(photo) {
    if (
        typeof photo !== "string" ||
        photo.length === 0 ||
        photo.length > MAX_ANDROID_PHOTO_LENGTH
    ) {
        return false;
    }

    const pattern =
        /^data:image\/(jpeg|jpg|png|webp);base64,[A-Za-z0-9+/]+={0,2}$/i;

    return pattern.test(photo);
}

// ==========================================
// HEALTH CHECK
// ==========================================

app.get("/health", (req, res) => {
    const mainConnected = Boolean(db && users);
    const backupConnected = Boolean(deleteDb && deletedUsers);

    res.status(mainConnected ? 200 : 503).json({
        success: mainConnected,
        message: "DOCU EASY USER SERVER is running",

        database: mainConnected
            ? "connected"
            : "disconnected",

        deleteBackupDatabase: backupConnected
            ? "connected"
            : "not_configured",

        registration: mainConnected && backupConnected
            ? "enabled"
            : "disabled_until_backup_database_connected"
    });
});

// ==========================================
// ROOT PAGE
// ==========================================

app.get("/", (req, res) => {
    res.json({
        success: true,
        message: "DOCU EASY USER SERVER is running",
        health: "/health"
    });
});

// ==========================================
// INDEX CREATION
// ==========================================

async function ensureIndex(collection, keys, options = {}) {
    const indexes = await collection.indexes();
    const requestedKeys = Object.entries(keys);

    const existing = indexes.find(index => {
        const existingKeys = Object.entries(index.key || {});

        return (
            existingKeys.length === requestedKeys.length &&
            requestedKeys.every(([key, value], position) => {
                return (
                    existingKeys[position][0] === key &&
                    existingKeys[position][1] === value
                );
            })
        );
    });

    if (existing) {
        if (options.unique === true && existing.unique !== true) {
            throw new Error(
                `Existing index ${existing.name} is not unique.`
            );
        }

        console.log("Index already exists:", existing.name);
        return;
    }

    await collection.createIndex(keys, options);

    console.log("Index created:", keys);
}

// ==========================================
// FIND DELETED ACCOUNT
// ==========================================

async function findDeletedAccount(number, gmail) {
    if (!deletedUsers) {
        throw new Error("Deleted users database is not connected.");
    }

    const matches = await deletedUsers.find({
        $or: [
            {
                number: String(number).trim()
            },
            {
                gmail: {
                    $regex: "^" + escapeRegex(gmail) + "$",
                    $options: "i"
                }
            }
        ]
    }).limit(10).toArray();

    const uniqueMatches = [];
    const seen = new Set();

    for (const item of matches) {
        const key = item._id
            ? String(item._id)
            : JSON.stringify([
                item.number || "",
                String(item.gmail || "").toLowerCase()
            ]);

        if (!seen.has(key)) {
            seen.add(key);
            uniqueMatches.push(item);
        }
    }

    return uniqueMatches;
}

// ==========================================
// SHARED REGISTER LOGIC
// ==========================================


async function handleRegister(req, res, options = {}) {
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

        const cleanName = String(name).trim();
        const cleanNumber = String(number).trim();
        const cleanGmail = String(gmail).trim().toLowerCase();

        if (!cleanName || !cleanNumber) {
            return res.status(400).json({
                success: false,
                message: "Enter valid name and number."
            });
        }

        if (!/^\S+@\S+\.\S+$/.test(cleanGmail)) {
            return res.status(400).json({
                success: false,
                message: "Enter a valid email address."
            });
        }

        // ======================================
        // ANDROID PHOTO VALIDATION
        // ======================================

        if (options.requirePhoto === true) {
            if (!isValidAndroidPhoto(finalPhoto)) {
                return res.status(400).json({
                    success: false,
                    message: "A valid profile photo is required. Maximum photo size is 5 MB."
                });
            }
        }

        // ======================================
        // CHECK DUPLICATE MAIN ACCOUNT
        // ======================================

        const existing = await users.findOne({
            $or: [
                { number: cleanNumber },
                {
                    gmail: {
                        $regex: "^" + escapeRegex(cleanGmail) + "$",
                        $options: "i"
                    }
                }
            ]
        });

        if (existing) {
            await logSecurity({
                event: "REGISTER_FAILED_DUPLICATE",
                identifier: cleanGmail,
                gmail: cleanGmail,
                number: cleanNumber,
                name: cleanName,
                ip: req.ip,
                userAgent: req.get("user-agent") || "",
                message: "Number or Gmail already registered."
            });

            return res.status(409).json({
                success: false,
                status: "DUPLICATE_ACCOUNT",
                message: "Number or Gmail already registered."
            });
        }

        // ======================================
        // BACKUP DATABASE CHECK
        // ======================================

        if (!deletedUsers) {
            return res.status(503).json({
                success: false,
                status: "BACKUP_DATABASE_UNAVAILABLE",
                message: "Registration is temporarily unavailable. Please try again later."
            });
        }

        // ======================================
        // FIND PREVIOUSLY DELETED ACCOUNT
        // ======================================

        const deletedMatches = await findDeletedAccount(
            cleanNumber,
            cleanGmail
        );

        // ======================================
        // MULTIPLE MATCHES = ADMIN REVIEW
        // ======================================

        if (deletedMatches.length > 1) {
            await logSecurity({
                event: "REGISTER_DELETED_ACCOUNT_CONFLICT",
                identifier: cleanGmail,
                gmail: cleanGmail,
                number: cleanNumber,
                name: cleanName,
                ip: req.ip,
                userAgent: req.get("user-agent") || "",
                message: "Multiple deleted account backups matched. Manual admin review required."
            });

            return res.status(409).json({
                success: false,
                status: "REVIEW_REQUIRED",
                message: "Your details match multiple previous accounts. Please contact admin."
            });
        }

        // ======================================
        // ACCOUNT STATUS
        //
        // Deleted account = ACCOUNT_HOLD
        // New account = ACTIVE
        //
        // ACCOUNT_HOLD = ADMIN CONTROLLED
        // NO AUTOMATIC ACTIVATION
        // ======================================

        const isDeletedAccount = deletedMatches.length === 1;

        const accountStatus = isDeletedAccount
            ? "ACCOUNT_HOLD"
            : "ACTIVE";

        const now = new Date();

        // ======================================
        // HASH PASSWORD
        // ======================================

        const hashedPassword = await bcrypt.hash(
            String(finalPassword),
            12
        );

        // ======================================
        // CREATE NEW USER
        // ======================================

        const newUser = {
            name: cleanName,
            number: cleanNumber,
            gmail: cleanGmail,
            password: hashedPassword,
            photo: finalPhoto,

            blocked: false,
            status: accountStatus,

            failedAttempts: 0,
            lockUntil: null,

            holdReason: isDeletedAccount
                ? "Previously deleted account matched. Admin approval required."
                : "",

            createdAt: now
        };

        const result = await users.insertOne(newUser);

        // ======================================
        // SECURITY LOG
        // ======================================

        await logSecurity({
            event: isDeletedAccount
                ? "REGISTER_ACCOUNT_HOLD"
                : "REGISTER_SUCCESS",

            identifier: getIdentifier(newUser),
            gmail: newUser.gmail,
            number: newUser.number,
            name: newUser.name,
            userId: result.insertedId,
            ip: req.ip,
            userAgent: req.get("user-agent") || "",

            message: isDeletedAccount
                ? "Deleted account re-registered. ACCOUNT_HOLD requires manual admin activation."
                : "New ACTIVE account registered successfully."
        });

        // ======================================
        // SAFE USER RESPONSE
        // ======================================

        const savedUser = safeUser({
            ...newUser,
            _id: result.insertedId
        });

        // ======================================
        // DELETED ACCOUNT RESPONSE
        // ======================================

        if (isDeletedAccount) {
            return res.status(201).json({
                success: true,
                status: "ACCOUNT_HOLD",
                message: "Your account is on HOLD. Please contact admin for activation.",
                user: savedUser
            });
        }

        // ======================================
        // NEW ACCOUNT RESPONSE
        // ======================================

        return res.status(201).json({
            success: true,
            status: "ACTIVE",
            message: "Registration successful.",
            user: savedUser
        });

    } catch (error) {

        if (error.code === 11000) {
            return res.status(409).json({
                success: false,
                status: "DUPLICATE_ACCOUNT",
                message: "Number or Gmail already registered."
            });
        }

        console.error("Register error:", error);

        return res.status(500).json({
            success: false,
            message: "Registration failed. Please try again."
        });
    }
}

// ==========================================
// WEBSITE REGISTER
// ==========================================

app.post("/api/register", registerLimiter, async (req, res) => {
    try {
        const result = await verifyCaptcha(
            req.body.captchaToken,
            req.ip
        );

        if (!result.valid) {
            return res.status(400).json({
                success: false,
                message: "CAPTCHA verification failed. Please try again."
            });
        }

        return await handleRegister(req, res);

    } catch (error) {
        console.error("Website register route error:", error);

        return res.status(500).json({
            success: false,
            message: "Registration failed."
        });
    }
});

// ==========================================
// ANDROID REGISTER
// ==========================================

app.post(
    "/api/app/register",
    registerLimiter,
    async (req, res) => {
        try {
            const valid = await consumeCaptchaTicket(
                req,
                res,
                "register"
            );

            if (!valid) return;

            return await handleRegister(req, res, {
                requirePhoto: true
            });

        } catch (error) {
            console.error("Android register route error:", error);

            return res.status(500).json({
                success: false,
                message: "Registration failed."
            });
        }
    }
);

// ==========================================
// SHARED LOGIN LOGIC
// ==========================================

async function handleLogin(req, res) {
    try {
        const identifier = String(
            req.body.identifier ||
            req.body.email ||
            req.body.number ||
            req.body.gmail ||
            ""
        ).trim();

        const password = String(
            req.body.password ||
            req.body.Password ||
            ""
        );

        if (!identifier || !password) {
            return res.status(400).json({
                success: false,
                message: "Enter your Gmail or number and password."
            });
        }

        // User login supports Gmail or number only.

        const isEmail = /^\S+@\S+\.\S+$/.test(identifier);

        const query = isEmail
            ? {
                gmail: {
                    $regex: "^" + escapeRegex(identifier) + "$",
                    $options: "i"
                }
            }
            : {
                number: identifier
            };

        const user = await users.findOne(query);

        if (!user) {
            await logSecurity({
                event: "LOGIN_FAILED_USER_NOT_FOUND",
                identifier,
                ip: req.ip,
                userAgent: req.get("user-agent") || "",
                message: "Login failed. Account not found."
            });

            return res.status(401).json({
                success: false,
                message: "Invalid Gmail/number or password."
            });
        }

        const userIdentifier = getIdentifier(user);

        const currentStatus = String(user.status || "")
            .trim()
            .toUpperCase();

        // ======================================
        // BLOCKED ACCOUNT CHECK
        // ======================================

        const blocked = String(user.blocked)
            .trim()
            .toLowerCase();

        if (
            blocked === "true" ||
            currentStatus === "BLOCKED"
        ) {
            await logSecurity({
                event: "LOGIN_BLOCKED_ACCOUNT",
                identifier: userIdentifier,
                gmail: user.gmail,
                number: user.number,
                name: user.name,
                userId: user._id,
                ip: req.ip,
                userAgent: req.get("user-agent") || "",
                message: "Blocked account login attempt."
            });

            return res.status(403).json({
                success: false,
                status: "BLOCKED",
                message: "Your account has been blocked. Please contact admin."
            });
        }

        // ======================================
        // ACCOUNT HOLD CHECK
        // ADMIN CONTROLLED - NO AUTO ACTIVATION
        // ======================================

        if (currentStatus === "ACCOUNT_HOLD") {
            await logSecurity({
                event: "LOGIN_ACCOUNT_HOLD",
                identifier: userIdentifier,
                gmail: user.gmail,
                number: user.number,
                name: user.name,
                userId: user._id,
                ip: req.ip,
                userAgent: req.get("user-agent") || "",
                message: "Login denied. Account is on ADMIN CONTROLLED HOLD."
            });

            return res.status(403).json({
                success: false,
                status: "ACCOUNT_HOLD",
                message: "Your account is on HOLD. Please contact admin for activation."
            });
        }

        // ======================================
        // ACTIVE LOGIN LOCK CHECK
        // ======================================

        if (user.lockUntil) {
            const lockUntil = new Date(user.lockUntil).getTime();

            if (
                Number.isFinite(lockUntil) &&
                lockUntil > Date.now()
            ) {
                const remaining = Math.ceil(
                    (lockUntil - Date.now()) / 1000
                );

                return res.status(429).json({
                    success: false,
                    status: "ACCOUNT_LOCKED",
                    remainingSeconds: remaining,
                    message: `Too many wrong password attempts. Try again after ${remaining} seconds.`
                });
            }

            // Expired lock: reset old attempts.

            await users.updateOne(
                { _id: user._id },
                {
                    $set: {
                        failedAttempts: 0,
                        lockUntil: null
                    }
                }
            );

            user.failedAttempts = 0;
            user.lockUntil = null;
        }

        // ======================================
        // PASSWORD VERIFICATION
        // ======================================

        const passwordMatches = await bcrypt.compare(
            password,
            String(user.password || "")
        );

        if (!passwordMatches) {
            const previousAttempts = Number(user.failedAttempts || 0);
            const attempts = previousAttempts + 1;

            const shouldLock = attempts >= LOCK_LIMIT;

            const newLockUntil = shouldLock
                ? new Date(Date.now() + LOCK_TIME)
                : null;

            await users.updateOne(
                { _id: user._id },
                {
                    $set: {
                        failedAttempts: shouldLock ? 0 : attempts,
                        lockUntil: newLockUntil
                    }
                }
            );

            await logSecurity({
                event: shouldLock
                    ? "LOGIN_ACCOUNT_LOCKED"
                    : "LOGIN_FAILED_WRONG_PASSWORD",

                identifier: userIdentifier,
                gmail: user.gmail,
                number: user.number,
                name: user.name,
                userId: user._id,
                ip: req.ip,
                userAgent: req.get("user-agent") || "",
                attempts,
                locked: shouldLock,

                message: shouldLock
                    ? "Account locked for 3 minutes after 3 wrong password attempts."
                    : `Wrong password attempt ${attempts} of ${LOCK_LIMIT}.`
            });

            if (shouldLock) {
                return res.status(429).json({
                    success: false,
                    status: "ACCOUNT_LOCKED",
                    remainingSeconds: Math.ceil(LOCK_TIME / 1000),
                    message: "3 wrong password attempts. Your account is locked for 3 minutes."
                });
            }

            return res.status(401).json({
                success: false,
                status: "WRONG_PASSWORD",
                attemptsRemaining: LOCK_LIMIT - attempts,
                message: `Incorrect password. ${LOCK_LIMIT - attempts} attempt(s) remaining.`
            });
        }

        // ======================================
        // CORRECT PASSWORD: RESET ATTEMPTS
        // ======================================

        await users.updateOne(
            { _id: user._id },
            {
                $set: {
                    failedAttempts: 0,
                    lockUntil: null
                }
            }
        );

        // ======================================
        // RE_ACCOUNT = 12 HOURS
        // REGISTERED_ADMIN = 24 HOURS
        // ======================================

        if (
            currentStatus === "RE_ACCOUNT" ||
            currentStatus === "REGISTERED_ADMIN"
        ) {
            const timedInfo = getTimedAccountInfo(user);

            if (!timedInfo) {
                return res.status(403).json({
                    success: false,
                    status: currentStatus,
                    message: "Account waiting time information is unavailable. Please contact admin."
                });
            }

            if (!timedInfo.ready) {
                if (timedInfo.remainingTime === null) {
                    return res.status(403).json({
                        success: false,
                        status: currentStatus,
                        message: "Account activation time is invalid. Please contact admin."
                    });
                }

                const remainingSeconds = Math.ceil(
                    timedInfo.remainingTime / 1000
                );

                const remainingHours = Math.floor(
                    remainingSeconds / 3600
                );

                const remainingMinutes = Math.ceil(
                    (remainingSeconds % 3600) / 60
                );

                return res.status(403).json({
                    success: false,
                    status: currentStatus,
                    remainingSeconds,
                    message: currentStatus === "RE_ACCOUNT"
                        ? `Your re-registered account is on hold. Please wait ${remainingHours} hour(s) and ${remainingMinutes} minute(s).`
                        : `Your admin-registered account is waiting for activation. Please wait ${remainingHours} hour(s) and ${remainingMinutes} minute(s).`
                });
            }

            // Time completed and password is correct.

            const activated = await activateTimedAccount(user);

            if (!activated) {
                const refreshed = await users.findOne({
                    _id: user._id
                });

                if (!refreshed || !isAccountActive(refreshed)) {
                    return res.status(403).json({
                        success: false,
                        status: refreshed?.status || currentStatus,
                        message: "Account activation could not be completed. Please try again."
                    });
                }
            }

            const refreshedUser = await users.findOne({
                _id: user._id
            });

            if (!isAccountActive(refreshedUser)) {
                return res.status(403).json({
                    success: false,
                    status: refreshedUser?.status || currentStatus,
                    message: "Your account is not active. Please contact admin."
                });
            }

            await logSecurity({
                event: "LOGIN_SUCCESS",
                identifier: userIdentifier,
                gmail: user.gmail,
                number: user.number,
                name: user.name,
                userId: user._id,
                ip: req.ip,
                userAgent: req.get("user-agent") || "",
                message: "Login successful after timed account activation."
            });

            return res.json({
                success: true,
                message: "Login successful.",
                user: safeUser(refreshedUser)
            });
        }

        // ======================================
        // ALL OTHER NON-ACTIVE STATUSES DENIED
        // ======================================

        if (!isAccountActive(user)) {
            await logSecurity({
                event: "LOGIN_INACTIVE_ACCOUNT",
                identifier: userIdentifier,
                gmail: user.gmail,
                number: user.number,
                name: user.name,
                userId: user._id,
                ip: req.ip,
                userAgent: req.get("user-agent") || "",
                message: `Login denied. Account status: ${currentStatus || "UNKNOWN"}.`
            });

            return res.status(403).json({
                success: false,
                status: currentStatus || "INACTIVE",
                message: "Your account is not active. Please contact admin."
            });
        }

        // ======================================
        // NORMAL ACTIVE ACCOUNT LOGIN
        // ======================================

        const activeUser = await users.findOne({
            _id: user._id
        });

        if (!isAccountActive(activeUser)) {
            return res.status(403).json({
                success: false,
                status: activeUser?.status || "INACTIVE",
                message: "Your account is not active. Please contact admin."
            });
        }

        await logSecurity({
            event: "LOGIN_SUCCESS",
            identifier: userIdentifier,
            gmail: user.gmail,
            number: user.number,
            name: user.name,
            userId: user._id,
            ip: req.ip,
            userAgent: req.get("user-agent") || "",
            message: "Login successful."
        });

        return res.json({
            success: true,
            message: "Login successful.",
            user: safeUser(activeUser)
        });

    } catch (error) {
        console.error("Login error:", error);

        return res.status(500).json({
            success: false,
            message: "Login failed. Please try again."
        });
    }
}

// ==========================================
// WEBSITE LOGIN
// ==========================================

app.post("/api/login", loginLimiter, async (req, res) => {
    try {
        const result = await verifyCaptcha(
            req.body.captchaToken,
            req.ip
        );

        if (!result.valid) {
            return res.status(400).json({
                success: false,
                message: "CAPTCHA verification failed. Please try again."
            });
        }

        return await handleLogin(req, res);

    } catch (error) {
        console.error("Website login route error:", error);

        return res.status(500).json({
            success: false,
            message: "Login failed."
        });
    }
});

// ==========================================
// ANDROID LOGIN
// ==========================================

app.post(
    "/api/app/login",
    loginLimiter,
    async (req, res) => {
        try {
            const valid = await consumeCaptchaTicket(
                req,
                res,
                "login"
            );

            if (!valid) return;

            return await handleLogin(req, res);

        } catch (error) {
            console.error("Android login route error:", error);

            return res.status(500).json({
                success: false,
                message: "Login failed."
            });
        }
    }
);

// ==========================================
// UNKNOWN ROUTES
// ==========================================

app.use((req, res) => {
    res.status(404).json({
        success: false,
        message: "Route not found."
    });
});

// ==========================================
// START SERVER
// ==========================================

async function startServer() {
    try {
        if (!process.env.RECAPTCHA_SECRET_KEY) {
            throw new Error("RECAPTCHA_SECRET_KEY is missing.");
        }

        const dbName = process.env.DB_NAME || "docu_easy";

        // MAIN DATABASE

        await client.connect();

        db = client.db(dbName);

        users = db.collection("users");
        securityLogs = db.collection("security_logs");

        console.log("MAIN MongoDB connected:", dbName);

        // SEPARATE DELETE BACKUP DATABASE

        if (deleteClient) {
            try {
                await deleteClient.connect();

                deleteDb = deleteClient.db("delete_users");
                deletedUsers = deleteDb.collection("delete_users");

                console.log("DELETE BACKUP MongoDB connected.");
                console.log("Delete Database: delete_users");
                console.log("Delete Collection: delete_users");

            } catch (backupError) {
                deleteDb = null;
                deletedUsers = null;

                console.error(
                    "DELETE BACKUP DATABASE CONNECTION FAILED:",
                    backupError.message
                );

                console.error(
                    "Registration will remain disabled until backup DB connects."
                );

                try {
                    await deleteClient.close();
                } catch (_) {
                    // Ignore close error.
                }
            }
        } else {
            console.warn("DELETE_MONGODB_URI is not configured.");
            console.warn("Registration will remain disabled.");
        }

        // CAPTCHA COLLECTION

        const existingCollections = await db.listCollections(
            { name: "captcha_tickets" },
            { nameOnly: true }
        ).toArray();

        if (existingCollections.length === 0) {
            await db.createCollection("captcha_tickets");
            console.log("captcha_tickets collection created");
        } else {
            console.log("captcha_tickets collection already exists");
        }

        captchaTickets = db.collection("captcha_tickets");

        // USER INDEXES

        await ensureIndex(
            users,
            { gmail: 1 },
            {
                unique: true,
                name: "unique_gmail"
            }
        );

        await ensureIndex(
            users,
            { number: 1 },
            {
                unique: true,
                name: "unique_number"
            }
        );

        // SECURITY LOG INDEX

        await ensureIndex(
            securityLogs,
            { createdAt: -1 },
            {
                name: "createdAt_-1"
            }
        );

        // CAPTCHA INDEXES

        await ensureIndex(
            captchaTickets,
            { ticket: 1 },
            {
                unique: true,
                name: "unique_captcha_ticket"
            }
        );

        await ensureIndex(
            captchaTickets,
            { expiresAt: 1 },
            {
                expireAfterSeconds: 0,
                name: "captcha_ticket_expiry"
            }
        );

        console.log("--------------------------------");
        console.log("DOCU EASY USER SERVER READY");
        console.log("Main Database: ENABLED");

        console.log(
            "Delete Backup Database:",
            deletedUsers ? "ENABLED" : "DISABLED"
        );

        console.log(
            "Registration:",
            deletedUsers ? "ENABLED" : "DISABLED"
        );

        console.log("New User Status: ACTIVE");
        console.log("Deleted User Re-registration: RE_ACCOUNT (12 HOURS)");
        console.log("Admin Registered Account: REGISTERED_ADMIN (24 HOURS)");
        console.log("ACCOUNT_HOLD: SEPARATE ADMIN CONTROL");
        console.log("Old Account Restore: DISABLED");
        console.log("Google reCAPTCHA v2: ENABLED");
        console.log("Login Security: ENABLED");
        console.log("--------------------------------");

        app.listen(PORT, () => {
            console.log(
                `DOCU EASY USER SERVER running on port ${PORT}`
            );
        });

    } catch (error) {
        console.error("SERVER START ERROR:", error);
        process.exit(1);
    }
}

startServer();