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

if (!process.env.MONGODB_URI) {
    console.error("MONGODB_URI is missing.");
    process.exit(1);
}

const client = new MongoClient(process.env.MONGODB_URI);

let db;
let users;
let securityLogs;

const LOCK_LIMIT = 3;
const LOCK_TIME = 3 * 60 * 1000;
const ADMIN_REGISTRATION_WAIT = 24 * 60 * 60 * 1000;

const ANDROID_PACKAGE_NAME = "com.example.docueasy";

// Android photo limit: approximately 5 MB original image
const MAX_ANDROID_PHOTO_LENGTH = 7 * 1024 * 1024;

// RATE LIMIT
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

// WEBSITE reCAPTCHA V2
async function verifyCaptcha(token, ip) {
    const secret = process.env.RECAPTCHA_SECRET_KEY;

    if (!secret || !token || typeof token !== "string") {
        return false;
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
            console.error(
                "Website CAPTCHA HTTP error:",
                response.status
            );
            return false;
        }

        const result = await response.json();

        return result.success === true;

    } catch (error) {
        console.error("Website CAPTCHA error:", error.message);
        return false;
    }
}

// ANDROID reCAPTCHA ENTERPRISE
async function verifyAndroidCaptcha(token, req, expectedAction) {
    const projectId = process.env.RECAPTCHA_PROJECT_ID;
    const apiKey = process.env.RECAPTCHA_ENTERPRISE_API_KEY;
    const siteKey = process.env.RECAPTCHA_ANDROID_SITE_KEY;

    if (
        !projectId ||
        !apiKey ||
        !siteKey ||
        !token ||
        typeof token !== "string"
    ) {
        console.error(
            "Android reCAPTCHA configuration or token is missing."
        );

        return {
            valid: false,
            reason: "CONFIGURATION_MISSING"
        };
    }

    // Validate score configuration
    const minimumScore = Number(
        process.env.RECAPTCHA_MIN_SCORE || 0.5
    );

    if (
        !Number.isFinite(minimumScore) ||
        minimumScore < 0 ||
        minimumScore > 1
    ) {
        console.error("Invalid RECAPTCHA_MIN_SCORE configuration.");

        return {
            valid: false,
            reason: "INVALID_SCORE_CONFIGURATION"
        };
    }

    try {
        const endpoint =
            "https://recaptchaenterprise.googleapis.com/v1/projects/" +
            encodeURIComponent(projectId) +
            "/assessments?key=" +
            encodeURIComponent(apiKey);

        const response = await fetch(endpoint, {
            method: "POST",
            headers: {
                "Content-Type": "application/json"
            },
            body: JSON.stringify({
                event: {
                    token,
                    siteKey,
                    expectedAction,
                    userIpAddress: req.ip,
                    userAgent: req.get("user-agent") || ""
                }
            })
        });

        const assessment = await response.json();

        if (!response.ok) {
            console.error(
                "Google Enterprise API error:",
                assessment.error?.message || response.status
            );

            return {
                valid: false,
                reason: "GOOGLE_API_ERROR"
            };
        }

        const properties = assessment.tokenProperties || {};
        const risk = assessment.riskAnalysis || {};

        // TOKEN VALIDATION
        if (properties.valid !== true) {
            console.warn(
                "Android CAPTCHA invalid:",
                properties.invalidReason || "UNKNOWN"
            );

            return {
                valid: false,
                reason: "INVALID_TOKEN"
            };
        }

        // ANDROID PACKAGE VALIDATION
        if (
            properties.androidPackageName !== ANDROID_PACKAGE_NAME
        ) {
            console.warn("Android CAPTCHA package mismatch.");

            return {
                valid: false,
                reason: "PACKAGE_MISMATCH"
            };
        }

        // ACTION VALIDATION
        if (properties.action !== expectedAction) {
            console.warn(
                "Android CAPTCHA action mismatch:",
                properties.action,
                "Expected:",
                expectedAction
            );

            return {
                valid: false,
                reason: "ACTION_MISMATCH"
            };
        }

        // SCORE VALIDATION
        const score = Number(risk.score);

        if (
            !Number.isFinite(score) ||
            score < 0 ||
            score > 1 ||
            score < minimumScore
        ) {
            console.warn(
                "Android CAPTCHA score rejected:",
                score,
                "Minimum:",
                minimumScore
            );

            return {
                valid: false,
                reason: "LOW_SCORE",
                score
            };
        }

        console.log(
            `Android CAPTCHA verified: ${expectedAction}, score: ${score}`
        );

        return {
            valid: true,
            score
        };

    } catch (error) {
        console.error(
            "Android CAPTCHA verification error:",
            error.message
        );

        return {
            valid: false,
            reason: "VERIFICATION_ERROR"
        };
    }
}

// ANDROID PHOTO VALIDATION
function isValidAndroidPhoto(photo) {
    if (
        typeof photo !== "string" ||
        photo.length === 0 ||
        photo.length > MAX_ANDROID_PHOTO_LENGTH
    ) {
        return false;
    }

    const photoPattern =
        /^data:image\/(jpeg|jpg|png|webp);base64,[A-Za-z0-9+/]+={0,2}$/i;

    return photoPattern.test(photo);
}

// HEALTH CHECK
app.get("/health", (req, res) => {
    res.json({
        success: true,
        message: "DOCU EASY USER SERVER is running",
        database: db ? "connected" : "disconnected"
    });
});

// SAFE USER RESPONSE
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

// IDENTIFIER
function getIdentifier(user, fallback = "") {
    return (
        user?.gmail ||
        user?.number ||
        fallback ||
        "Unknown"
    );
}

// ACCOUNT STATUS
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

// SECURITY LOG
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

// INDEX CREATION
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

// SHARED REGISTRATION LOGIC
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

        if (!/^\S+@\S+\.\S+$/.test(cleanGmail)) {
            return res.status(400).json({
                success: false,
                message: "Enter a valid email address."
            });
        }

        // ANDROID PHOTO REQUIRED
        if (options.requirePhoto === true) {
            if (!isValidAndroidPhoto(finalPhoto)) {
                return res.status(400).json({
                    success: false,
                    message: "A valid profile photo is required. Maximum photo size is 5 MB."
                });
            }
        }

        const existing = await users.findOne({
            $or: [
                { number: cleanNumber },
                { gmail: cleanGmail }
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
                message: "Number or Gmail already registered"
            });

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
            name: cleanName,
            number: cleanNumber,
            gmail: cleanGmail,
            password: hashedPassword,
            photo: finalPhoto,
            blocked: false,
            status: "ACTIVE",
            failedAttempts: 0,
            lockUntil: null,
            createdAt: new Date()
        };

        const result = await users.insertOne(newUser);

        await logSecurity({
            event: "REGISTER_SUCCESS",
            identifier: getIdentifier(newUser),
            gmail: newUser.gmail,
            number: newUser.number,
            name: newUser.name,
            userId: result.insertedId,
            ip: req.ip,
            userAgent: req.get("user-agent") || "",
            message: "New user registered"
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
        if (error.code === 11000) {
            return res.status(409).json({
                success: false,
                message: "Number or Gmail already registered."
            });
        }

        console.error("Register error:", error);

        return res.status(500).json({
            success: false,
            message: "Registration failed."
        });
    }
}

// WEBSITE REGISTER - V2 CAPTCHA
app.post("/api/register", registerLimiter, async (req, res) => {
    const captchaValid = await verifyCaptcha(
        req.body.captchaToken,
        req.ip
    );

    if (!captchaValid) {
        return res.status(400).json({
            success: false,
            message: "CAPTCHA verification failed. Please try again."
        });
    }

    return handleRegister(req, res);
});

// ANDROID REGISTER - ENTERPRISE CAPTCHA
app.post("/api/app/register", registerLimiter, async (req, res) => {
    const captchaResult = await verifyAndroidCaptcha(
        req.body.captchaToken,
        req,
        "register"
    );

    if (!captchaResult.valid) {
        await logSecurity({
            event: "ANDROID_REGISTER_CAPTCHA_FAILED",
            identifier: String(req.body.gmail || "").trim(),
            gmail: String(req.body.gmail || "").trim().toLowerCase(),
            number: String(req.body.number || "").trim(),
            ip: req.ip,
            userAgent: req.get("user-agent") || "",
            message: captchaResult.reason ||
                "Android registration CAPTCHA failed"
        });

        return res.status(403).json({
            success: false,
            message: "Security verification failed. Please try again."
        });
    }

    // Android registration must include a valid profile photo
    return handleRegister(req, res, {
        requirePhoto: true
    });
});

// SHARED LOGIN LOGIC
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

        let user = await users.findOne({
            $or: [
                { number: loginValue },
                { gmail: normalized }
            ]
        });

        const ip = req.ip;
        const userAgent = req.get("user-agent") || "";

        if (!user) {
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
        if (user.status === "REGISTERED_ADMIN") {
            const registeredTime = new Date(
                user.registeredAdminAt
            ).getTime();

            const currentTime = Date.now();

            if (!Number.isFinite(registeredTime)) {
                await logSecurity({
                    event: "ADMIN_REGISTERED_INVALID_DATE",
                    identifier: getIdentifier(user, loginValue),
                    gmail: user.gmail || "",
                    number: user.number || "",
                    name: user.name || "",
                    userId: user._id,
                    ip,
                    userAgent,
                    message: "Admin registration date is invalid"
                });

                return res.status(403).json({
                    success: false,
                    message: "Account registration time is invalid. Please contact admin."
                });
            }

            const elapsedTime = currentTime - registeredTime;

            if (elapsedTime < ADMIN_REGISTRATION_WAIT) {
                const remainingMilliseconds =
                    ADMIN_REGISTRATION_WAIT - elapsedTime;

                const remainingHours = Math.ceil(
                    remainingMilliseconds / (60 * 60 * 1000)
                );

                await logSecurity({
                    event: "ADMIN_REGISTERED_WAITING",
                    identifier: getIdentifier(user, loginValue),
                    gmail: user.gmail || "",
                    number: user.number || "",
                    name: user.name || "",
                    userId: user._id,
                    ip,
                    userAgent,
                    message: "Admin registered account is waiting for 24 hours activation"
                });

                return res.status(403).json({
                    success: false,
                    message: "Your account is waiting for activation. Please try again after 24 hours.",
                    status: "REGISTERED_ADMIN",
                    remainingHours
                });
            }

            // Do not auto-activate blocked accounts
            const activationResult = await users.updateOne(
                {
                    _id: user._id,
                    status: "REGISTERED_ADMIN",
                    registeredAdminAt: user.registeredAdminAt,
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

            user = await users.findOne({
                _id: user._id
            });

            await logSecurity({
                event: activationResult.modifiedCount === 1
                    ? "ADMIN_REGISTERED_AUTO_ACTIVATED"
                    : "ADMIN_REGISTERED_ACTIVATION_CHECK",
                identifier: getIdentifier(user, loginValue),
                gmail: user?.gmail || "",
                number: user?.number || "",
                name: user?.name || "",
                userId: user?._id,
                ip,
                userAgent,
                message: activationResult.modifiedCount === 1
                    ? "Admin registered account automatically activated after 24 hours"
                    : "Account activation rechecked"
            });
        }

        // STATUS CHECK
        if (!isAccountActive(user)) {
            await logSecurity({
                event: "LOGIN_BLOCKED_INACTIVE_ACCOUNT",
                identifier: getIdentifier(user, loginValue),
                gmail: user.gmail || "",
                number: user.number || "",
                name: user.name || "",
                userId: user._id,
                ip,
                userAgent,
                message: "Login denied: account is blocked or inactive"
            });

            return res.status(403).json({
                success: false,
                message: "Your account is inactive or blocked. Please contact admin."
            });
        }

        // LOCK CHECK
        if (
            user.lockUntil &&
            new Date(user.lockUntil) > new Date()
        ) {
            const remainingSeconds = Math.ceil(
                (new Date(user.lockUntil).getTime() - Date.now()) / 1000
            );

            await logSecurity({
                event: "LOGIN_BLOCKED_ACCOUNT_LOCKED",
                identifier: getIdentifier(user, loginValue),
                gmail: user.gmail || "",
                number: user.number || "",
                name: user.name || "",
                userId: user._id,
                ip,
                userAgent,
                message: "Login attempted while account was locked"
            });

            return res.status(423).json({
                success: false,
                message: "Account locked. Please wait 3 minutes.",
                lockUntil: user.lockUntil,
                remainingSeconds
            });
        }

        // PASSWORD CHECK
        const validPassword = await bcrypt.compare(
            String(loginPassword),
            user.password
        );

        if (!validPassword) {
            const attempts = (user.failedAttempts || 0) + 1;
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
                { _id: user._id },
                { $set: update }
            );

            await logSecurity({
                event: "LOGIN_FAILED",
                identifier: getIdentifier(user, loginValue),
                gmail: user.gmail || "",
                number: user.number || "",
                name: user.name || "",
                userId: user._id,
                ip,
                userAgent,
                attempts,
                locked: isLocked,
                message: "Incorrect password"
            });

            if (isLocked) {
                await logSecurity({
                    event: "ACCOUNT_LOCKED",
                    identifier: getIdentifier(user, loginValue),
                    gmail: user.gmail || "",
                    number: user.number || "",
                    name: user.name || "",
                    userId: user._id,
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
                _id: user._id,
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
            const latestUser = await users.findOne({
                _id: user._id
            });

            await logSecurity({
                event: "LOGIN_BLOCKED_INACTIVE_ACCOUNT",
                identifier: getIdentifier(latestUser, loginValue),
                gmail: latestUser?.gmail || user.gmail || "",
                number: latestUser?.number || user.number || "",
                name: latestUser?.name || user.name || "",
                userId: user._id,
                ip,
                userAgent,
                message: "Final account status verification failed"
            });

            return res.status(403).json({
                success: false,
                message: "Your account is inactive or blocked. Please contact admin."
            });
        }

        await logSecurity({
            event: "LOGIN_SUCCESS",
            identifier: getIdentifier(user, loginValue),
            gmail: user.gmail || "",
            number: user.number || "",
            name: user.name || "",
            userId: user._id,
            ip,
            userAgent,
            message: "User login successful"
        });

        return res.json({
            success: true,
            message: "Login successful.",
            user: safeUser(user)
        });

    } catch (error) {
        console.error("Login error:", error);

        return res.status(500).json({
            success: false,
            message: "Login failed. Please try again."
        });
    }
}

// WEBSITE LOGIN - V2 CAPTCHA
app.post("/api/login", loginLimiter, async (req, res) => {
    const captchaValid = await verifyCaptcha(
        req.body.captchaToken,
        req.ip
    );

    if (!captchaValid) {
        return res.status(400).json({
            success: false,
            message: "CAPTCHA verification failed. Please try again."
        });
    }

    return handleLogin(req, res);
});

// ANDROID LOGIN - ENTERPRISE CAPTCHA
app.post("/api/app/login", loginLimiter, async (req, res) => {
    const captchaResult = await verifyAndroidCaptcha(
        req.body.captchaToken,
        req,
        "login"
    );

    if (!captchaResult.valid) {
        await logSecurity({
            event: "ANDROID_CAPTCHA_FAILED",
            identifier: String(req.body.identifier || "").trim(),
            ip: req.ip,
            userAgent: req.get("user-agent") || "",
            message: captchaResult.reason || "Android CAPTCHA failed"
        });

        return res.status(403).json({
            success: false,
            message: "Security verification failed. Please try again."
        });
    }

    return handleLogin(req, res);
});

// FRONTEND FALLBACK
app.get(/.*/, (req, res) => {
    res.sendFile(
        path.join(__dirname, "public", "index.html")
    );
});

// START SERVER
async function startServer() {
    try {
        if (!process.env.MONGODB_URI) {
            throw new Error("MONGODB_URI is missing.");
        }

        if (!process.env.RECAPTCHA_SECRET_KEY) {
            throw new Error("RECAPTCHA_SECRET_KEY is missing.");
        }

        const dbName = process.env.DB_NAME || "docu_easy";

        await client.connect();

        db = client.db(dbName);

        users = db.collection("users");
        securityLogs = db.collection("security_logs");

        await ensureIndex(
            users,
            { gmail: 1 },
            { unique: true }
        );

        await ensureIndex(
            users,
            { number: 1 },
            { unique: true }
        );

        await ensureIndex(
            securityLogs,
            { createdAt: -1 }
        );

        console.log("MongoDB connected:", dbName);

        if (
            !process.env.RECAPTCHA_PROJECT_ID ||
            !process.env.RECAPTCHA_ENTERPRISE_API_KEY ||
            !process.env.RECAPTCHA_ANDROID_SITE_KEY
        ) {
            console.warn(
                "WARNING: Android reCAPTCHA settings are incomplete. Android registration and login will be rejected."
            );
        }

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