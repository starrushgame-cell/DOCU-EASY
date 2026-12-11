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

const LOCK_LIMIT = 3;
const LOCK_TIME = 3 * 60 * 1000;
const ADMIN_REGISTRATION_WAIT = 24 * 60 * 60 * 1000;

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

    // De-duplicate the same backup record.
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

        // STEP 1: REQUIRED FIELD VALIDATION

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

        // STEP 2: ANDROID PHOTO VALIDATION

        if (options.requirePhoto === true) {
            if (!isValidAndroidPhoto(finalPhoto)) {
                return res.status(400).json({
                    success: false,
                    message: "A valid profile photo is required. Maximum photo size is 5 MB."
                });
            }
        }

        // STEP 3: CHECK MAIN DATABASE DUPLICATES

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

        // STEP 4: BACKUP DATABASE CONNECTION CHECK

        if (!deletedUsers) {
            return res.status(503).json({
                success: false,
                status: "BACKUP_DATABASE_UNAVAILABLE",
                message: "Registration is temporarily unavailable. Please try again later."
            });
        }

        // STEP 5: CHECK DELETED ACCOUNT BACKUP

        const deletedMatches = await findDeletedAccount(
            cleanNumber,
            cleanGmail
        );

        // MULTIPLE MATCHES: MANUAL REVIEW
        // No account will be created in this case.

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

        // STEP 6: DETERMINE NEW ACCOUNT STATUS

        const isDeletedAccount = deletedMatches.length === 1;

        const accountStatus = isDeletedAccount
            ? "ACCOUNT_HOLD"
            : "ACTIVE";

        // STEP 7: HASH NEW PASSWORD

        const hashedPassword = await bcrypt.hash(
            String(finalPassword),
            12
        );

        // STEP 8: CREATE NEW ACCOUNT
        // Deleted account match = ACCOUNT_HOLD
        // New identity = ACTIVE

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
                ? "Previously deleted account matched. Admin activation required."
                : "",

            createdAt: new Date()
        };

        // SAVE NEW ACCOUNT IN MAIN DATABASE

        const result = await users.insertOne(newUser);

        // STEP 9: SECURITY LOG

        await logSecurity({
            event: isDeletedAccount
                ? "REGISTER_DELETED_ACCOUNT_HOLD"
                : "REGISTER_SUCCESS",

            identifier: getIdentifier(newUser),
            gmail: newUser.gmail,
            number: newUser.number,
            name: newUser.name,
            userId: result.insertedId,
            ip: req.ip,
            userAgent: req.get("user-agent") || "",

            message: isDeletedAccount
                ? "New account created successfully with ACCOUNT_HOLD status. Admin activation required."
                : "New ACTIVE account registered successfully."
        });

        // STEP 10: RESPONSE

        if (isDeletedAccount) {
            return res.status(201).json({
                success: true,
                status: "ACCOUNT_HOLD",
                message: "Your new account has been created. Your account is on HOLD. Please contact admin for activation.",
                user: safeUser({
                    ...newUser,
                    _id: result.insertedId
                })
            });
        }

        return res.status(201).json({
            success: true,
            status: "ACTIVE",
            message: "Registration successful.",
            user: safeUser({
                ...newUser,
                _id: result.insertedId
            })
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

    return handleRegister(req, res);
});

// ==========================================
// ANDROID REGISTER
// ==========================================

app.post(
    "/api/app/register",
    registerLimiter,
    async (req, res) => {
        const valid = await consumeCaptchaTicket(
            req,
            res,
            "register"
        );

        if (!valid) return;

        return handleRegister(req, res, {
            requirePhoto: true
        });
    }
);

// ==========================================
// SHARED LOGIN LOGIC
// ==========================================

async function handleLogin(req, res) {
    try {
        const {
            identifier,
            number,
            gmail,
            password,
            Password
        } = req.body;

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

        let currentUser = user;

        const ip = req.ip;
        const userAgent = req.get("user-agent") || "";

        if (!currentUser) {
            await logSecurity({
                event: "LOGIN_FAILED_UNKNOWN_ACCOUNT",
                identifier: loginValue,
                gmail: loginValue.includes("@") ? normalized : "",
                number: loginValue.includes("@") ? "" : loginValue,
                ip,
                userAgent,
                message: "Login attempted with unknown account"
            });

            return res.status(401).json({
                success: false,
                message: "Invalid login details."
            });
        }

        // ADMIN AUTO ACTIVATION AFTER 24 HOURS

        if (currentUser.status === "REGISTERED_ADMIN") {
            const registeredTime = new Date(
                currentUser.registeredAdminAt
            ).getTime();

            if (!Number.isFinite(registeredTime)) {
                return res.status(403).json({
                    success: false,
                    message: "Account registration time is invalid. Please contact admin."
                });
            }

            const elapsedTime = Date.now() - registeredTime;

            if (elapsedTime < ADMIN_REGISTRATION_WAIT) {
                const remainingHours = Math.ceil(
                    (ADMIN_REGISTRATION_WAIT - elapsedTime) /
                    (60 * 60 * 1000)
                );

                await logSecurity({
                    event: "ADMIN_REGISTERED_WAITING",
                    identifier: getIdentifier(currentUser, loginValue),
                    gmail: currentUser.gmail || "",
                    number: currentUser.number || "",
                    name: currentUser.name || "",
                    userId: currentUser._id,
                    ip,
                    userAgent,
                    message: "Admin registration is waiting for 24 hours activation"
                });

                return res.status(403).json({
                    success: false,
                    message: "Your account is waiting for activation. Please try again after 24 hours.",
                    status: "REGISTERED_ADMIN",
                    remainingHours
                });
            }

            await users.updateOne(
                {
                    _id: currentUser._id,
                    status: "REGISTERED_ADMIN",
                    registeredAdminAt: currentUser.registeredAdminAt,
                    $nor: [
                        { blocked: true },
                        { blocked: { $regex: /^true$/i } }
                    ]
                },
                {
                    $set: {
                        status: "ACTIVE",
                        activatedAt: new Date()
                    }
                }
            );

            currentUser = await users.findOne({
                _id: currentUser._id
            });
        }

        // ACCOUNT STATUS CHECK

        if (!isAccountActive(currentUser)) {
            await logSecurity({
                event: "LOGIN_BLOCKED_INACTIVE_ACCOUNT",
                identifier: getIdentifier(currentUser, loginValue),
                gmail: currentUser.gmail || "",
                number: currentUser.number || "",
                name: currentUser.name || "",
                userId: currentUser._id,
                ip,
                userAgent,
                message: "Login denied: account is on hold, blocked or inactive"
            });

            const status = String(
                currentUser.status || "INACTIVE"
            ).trim().toUpperCase();

            if (
                status === "ACCOUNT_HOLD" ||
                status === "HOLD"
            ) {
                return res.status(403).json({
                    success: false,
                    status: "ACCOUNT_HOLD",
                    message: "ACCOUNT_HOLD"
                });
            }

            return res.status(403).json({
                success: false,
                status,
                message: "Your account is inactive or blocked. Please contact admin."
            });
        }

        // LOCK CHECK

        if (
            currentUser.lockUntil &&
            new Date(currentUser.lockUntil) > new Date()
        ) {
            const remainingSeconds = Math.ceil(
                (
                    new Date(currentUser.lockUntil).getTime() -
                    Date.now()
                ) / 1000
            );

            return res.status(423).json({
                success: false,
                message: "Account locked. Please wait 3 minutes.",
                lockUntil: currentUser.lockUntil,
                remainingSeconds
            });
        }

        // PASSWORD CHECK

        const validPassword = await bcrypt.compare(
            String(loginPassword),
            currentUser.password
        );

        if (!validPassword) {
            const attempts = (currentUser.failedAttempts || 0) + 1;
            const isLocked = attempts >= LOCK_LIMIT;

            const update = isLocked
                ? {
                    failedAttempts: 0,
                    lockUntil: new Date(Date.now() + LOCK_TIME)
                }
                : {
                    failedAttempts: attempts
                };

            await users.updateOne(
                { _id: currentUser._id },
                { $set: update }
            );

            await logSecurity({
                event: "LOGIN_FAILED",
                identifier: getIdentifier(currentUser, loginValue),
                gmail: currentUser.gmail || "",
                number: currentUser.number || "",
                name: currentUser.name || "",
                userId: currentUser._id,
                ip,
                userAgent,
                attempts,
                locked: isLocked,
                message: "Incorrect password"
            });

            if (isLocked) {
                await logSecurity({
                    event: "ACCOUNT_LOCKED",
                    identifier: getIdentifier(currentUser, loginValue),
                    gmail: currentUser.gmail || "",
                    number: currentUser.number || "",
                    name: currentUser.name || "",
                    userId: currentUser._id,
                    ip,
                    userAgent,
                    locked: true,
                    message: "Account locked after 3 incorrect passwords"
                });

                return res.status(423).json({
                    success: false,
                    message: "3 wrong passwords. Account locked for 3 minutes.",
                    lockUntil: update.lockUntil,
                    remainingSeconds: 180
                });
            }

            return res.status(401).json({
                success: false,
                message: "Invalid login details.",
                attemptsRemaining: LOCK_LIMIT - attempts
            });
        }

        // FINAL ACCOUNT STATUS CHECK

        const finalCheck = await users.updateOne(
            {
                _id: currentUser._id,
                status: "ACTIVE",
                $nor: [
                    { blocked: true },
                    { blocked: { $regex: /^true$/i } }
                ]
            },
            {
                $set: {
                    failedAttempts: 0,
                    lockUntil: null,
                    lastLogin: new Date()
                }
            }
        );

        if (finalCheck.matchedCount !== 1) {
            return res.status(403).json({
                success: false,
                status: String(currentUser.status || "INACTIVE").toUpperCase(),
                message: "Your account is inactive or blocked. Please contact admin."
            });
        }

        await logSecurity({
            event: "LOGIN_SUCCESS",
            identifier: getIdentifier(currentUser, loginValue),
            gmail: currentUser.gmail || "",
            number: currentUser.number || "",
            name: currentUser.name || "",
            userId: currentUser._id,
            ip,
            userAgent,
            message: "User login successful"
        });

        return res.json({
            success: true,
            message: "Login successful.",
            user: safeUser(currentUser)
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

    return handleLogin(req, res);
});

// ==========================================
// ANDROID LOGIN
// ==========================================

app.post(
    "/api/app/login",
    loginLimiter,
    async (req, res) => {
        const valid = await consumeCaptchaTicket(
            req,
            res,
            "login"
        );

        if (!valid) return;

        return handleLogin(req, res);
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
        console.log("Deleted User Re-registration: NEW ACCOUNT CREATED WITH ACCOUNT_HOLD");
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