const express = require("express");
const path = require("path");
const crypto = require("crypto");
const bcrypt = require("bcryptjs");
const { MongoClient, ObjectId } = require("mongodb");
const nodemailer = require("nodemailer");
const { rateLimit } = require("express-rate-limit");
const { OAuth2Client } = require("google-auth-library");
const { v2: cloudinary } = require("cloudinary");

require("dotenv").config();

cloudinary.config({
    cloud_name: process.env.CLOUDINARY_CLOUD_NAME,
    api_key: process.env.CLOUDINARY_API_KEY,
    api_secret: process.env.CLOUDINARY_API_SECRET,
    secure: true
});

if (
    !process.env.CLOUDINARY_CLOUD_NAME ||
    !process.env.CLOUDINARY_API_KEY ||
    !process.env.CLOUDINARY_API_SECRET
) {
    console.error("Cloudinary configuration is missing.");
    process.exit(1);
}

const app = express();
const googleAuthClient = new OAuth2Client();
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
let profileOtps;
let deleteDb = null;
let deletedUsers = null;
let gmailChangeGrants;
let walletCredits;
let walletDebits;
let walletReservations;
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
const PROFILE_OTP_LIFETIME = 5 * 60 * 1000;
const PROFILE_OTP_MAX_ATTEMPTS = 5;
const PROFILE_TOKEN_SECRET = process.env.PROFILE_TOKEN_SECRET;
const PROFILE_OTP_RESEND_WAIT = 60 * 1000;
const GMAIL_CHANGE_GRANT_LIFETIME = 5 * 60 * 1000;
function hashGmailGrant(token) {
    return crypto
        .createHash("sha256")
        .update(String(token))
        .digest("hex");
}
const profileOtpLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    limit: 10,
    standardHeaders: "draft-8",
    legacyHeaders: false,
    message: {
        success: false,
        message: "Too many OTP requests. Please try again later."
    }
});

// ANDROID: ONE ACTIVE DEVICE PER USER.
// Every successful Android login increments tokenVersion,
// immediately invalidating the previous device token.
async function createProfileToken(user) {
    const result = await users.findOneAndUpdate(
        {
            _id: user._id,
            status: "ACTIVE",
            blocked: { $nin: [true, "true"] }
        },
        {
            $inc: { tokenVersion: 1 },
            $set: { lastAppLoginAt: new Date() }
        },
        { returnDocument: "after" }
    );

    // Compatible with MongoDB Node driver versions that return either
    // the document directly or a ModifyResult containing .value.
    const activeUser = result && Object.prototype.hasOwnProperty.call(result, "value")
        ? result.value
        : result;

    if (!activeUser || !isAccountActive(activeUser)) {
        throw new Error("Account is no longer active. Login was cancelled.");
    }

    const payload = {
        sub: String(activeUser._id),
        // No fixed expiry: this token stays valid until a new device login,
        // user logout, admin force logout, or account block increments tokenVersion.
        ver: Number(activeUser.tokenVersion || 0)
    };

    const encoded = Buffer
        .from(JSON.stringify(payload))
        .toString("base64url");

    const signature = crypto
        .createHmac("sha256", PROFILE_TOKEN_SECRET)
        .update(encoded)
        .digest("base64url");

    return `${encoded}.${signature}`;
}

function verifyProfileToken(token) {
    try {
        if (!PROFILE_TOKEN_SECRET || typeof token !== "string") {
            return null;
        }

        const parts = token.split(".");
        if (parts.length !== 2) return null;

        const [encoded, suppliedSignature] = parts;

        const expectedSignature = crypto
            .createHmac("sha256", PROFILE_TOKEN_SECRET)
            .update(encoded)
            .digest();

        const actualSignature = Buffer.from(
            suppliedSignature,
            "base64url"
        );

        if (
            actualSignature.length !== expectedSignature.length ||
            !crypto.timingSafeEqual(actualSignature, expectedSignature)
        ) {
            return null;
        }

        const payload = JSON.parse(
            Buffer.from(encoded, "base64url").toString("utf8")
        );

        if (
            !payload.sub ||
            !ObjectId.isValid(payload.sub)
        ) {
            return null;
        }

        // Old tokens carrying exp remain supported until their original expiry.
        // New Android tokens omit exp and are revoked through tokenVersion.
        if (
            payload.exp !== undefined &&
            (!Number.isFinite(payload.exp) || payload.exp <= Date.now())
        ) {
            return null;
        }

        return payload;
    } catch (_) {
        return null;
    }
}

async function requireAppUser(req, res, next) {
    try {
        const header = String(req.get("authorization") || "");
        const match = header.match(/^Bearer\s+(.+)$/i);

        if (!match) {
            return res.status(401).json({
                success: false,
                message: "Login session expired. Please login again."
            });
        }

        const payload = verifyProfileToken(match[1]);

        if (!payload) {
            return res.status(401).json({
                success: false,
                message: "Invalid or expired login session."
            });
        }

        const user = await users.findOne({
            _id: new ObjectId(payload.sub)
        });

        if (
            !user ||
            !isAccountActive(user) ||
            Number(user.tokenVersion || 0) !== Number(payload.ver || 0)
        ) {
            return res.status(401).json({
                success: false,
                message: "Your session is no longer valid. Please login again."
            });
        }

        req.appUser = user;
        req.appTokenPayload = payload;
        next();

    } catch (error) {
        console.error("Profile authentication error:", error.message);

        return res.status(500).json({
            success: false,
            message: "Authentication error."
        });
    }
}

async function sendBrevoEmail(email, subject, message) {
    if (!process.env.BREVO_API_KEY || !process.env.BREVO_SENDER_EMAIL) {
        throw new Error("Brevo configuration is incomplete.");
    }

    const response = await fetch("https://api.brevo.com/v3/smtp/email", {
        method: "POST",
        headers: {
            "accept": "application/json",
            "api-key": process.env.BREVO_API_KEY,
            "content-type": "application/json"
        },
        body: JSON.stringify({
            sender: {
                name: "DOCU EASY Security",
                email: process.env.BREVO_SENDER_EMAIL
            },
            to: [{ email }],
            subject,
            textContent: message
        }),
        signal: AbortSignal.timeout(20000)
    });

    if (!response.ok) {
        const errorText = await response.text();
        throw new Error(
            `Brevo API failed (${response.status}): ${errorText.slice(0, 400)}`
        );
    }

    return true;
}

function hashProfileOtp(code) {
    return crypto
        .createHmac("sha256", PROFILE_TOKEN_SECRET)
        .update(String(code))
        .digest("hex");
}
async function sendProfileOtp(email, code, purpose) {
    const subject = purpose === "GMAIL_CHANGE"
        ? "DOCU EASY - Verify your new Gmail"
        : "DOCU EASY - Password change verification";

    const message = purpose === "GMAIL_CHANGE"
        ? `Your DOCU EASY Gmail change verification code is: ${code}\n\nThis code expires in 5 minutes. Do not share it with anyone.`
        : `Your DOCU EASY password change verification code is: ${code}\n\nThis code expires in 5 minutes. Do not share it with anyone.`;

    await sendBrevoEmail(email, subject, message);
}
async function getApproximateLocation(ip) {
    try {
        const cleanIp = String(ip || "").replace(/^::ffff:/, "");

        if (
            !cleanIp ||
            cleanIp === "::1" ||
            cleanIp === "127.0.0.1" ||
            cleanIp.startsWith("10.") ||
            cleanIp.startsWith("192.168.") ||
            cleanIp.startsWith("172.16.")
        ) {
            return "Unavailable";
        }

        const response = await fetch(
            `https://ipwho.is/${encodeURIComponent(cleanIp)}`,
            { signal: AbortSignal.timeout(4000) }
        );

        if (!response.ok) return "Unavailable";

        const data = await response.json();

        if (!data.success) return "Unavailable";

        return [
            data.city,
            data.region,
            data.country
        ].filter(Boolean).join(", ") || "Unavailable";

    } catch (_) {
        return "Unavailable";
    }
}

async function sendProfileSecurityAlert(email, title, req, changedDetail) {
    try {
        const ip = String(req.ip || "");
        const device = String(req.get("user-agent") || "Unknown device");
        const location = await getApproximateLocation(ip);

        const message =
            `A security-related change was made to your DOCU EASY account.\n\n` +
            `Change: ${title}\n` +
            `${changedDetail}\n` +
            `Date: ${new Date().toISOString()}\n` +
            `Device: ${device}\n` +
            `Approximate location: ${location}\n` +
            `IP address: ${ip || "Unavailable"}\n\n` +
            `If you did not make this change, contact DOCU EASY support immediately.\n\n` +
            `Your password and verification code are never included in this alert.`;

        await sendBrevoEmail(
            email,
            `DOCU EASY Security Alert: ${title}`,
            message
        );

    } catch (error) {
        console.error("Security alert email error:", error.message);
    }
}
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
    const walletBalancePaise =
        Number.isSafeInteger(user.walletBalancePaise) &&
            user.walletBalancePaise >= 0
            ? user.walletBalancePaise
            : 0;

    return {
        id: user._id.toString(),
        name: user.name,
        number: user.number,
        gmail: user.gmail,
        photo: user.photo || "",
        status: user.status || "ACTIVE",
        createdAt: user.createdAt,

        // Wallet
        walletBalancePaise,
        walletBalance: walletBalancePaise / 100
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

async function createProfileOtp(user, purpose, targetEmail, extra = {}) {
    if (!profileOtps) {
        throw new Error("Profile OTP collection is not ready.");
    }

    const now = new Date();

    const previous = await profileOtps.findOne({
        userId: user._id,
        purpose,
        createdAt: {
            $gt: new Date(now.getTime() - PROFILE_OTP_RESEND_WAIT)
        }
    });

    if (previous) {
        return {
            success: false,
            message: "Please wait 60 seconds before requesting another OTP."
        };
    }

    const code = String(crypto.randomInt(100000, 1000000));

    const record = {
        userId: user._id,
        purpose,
        targetEmail,
        otpHash: hashProfileOtp(code),
        attempts: 0,
        createdAt: now,
        expiresAt: new Date(now.getTime() + PROFILE_OTP_LIFETIME),
        consumedAt: null,
        ...extra
    };

    await profileOtps.deleteMany({
        userId: user._id,
        purpose
    });

    await profileOtps.insertOne(record);

    try {
        await sendProfileOtp(targetEmail, code, purpose);
    } catch (error) {
        await profileOtps.deleteOne({
            userId: user._id,
            purpose,
            otpHash: record.otpHash
        });

        throw error;
    }

    return {
        success: true,
        message: `Verification OTP sent to ${targetEmail}.`
    };
}

async function verifyProfileOtp(user, purpose, code) {
    const cleanCode = String(code || "").trim();

    if (!/^\d{6}$/.test(cleanCode)) {
        return {
            success: false,
            message: "Enter the valid 6-digit OTP."
        };
    }

    const record = await profileOtps.findOne({
        userId: user._id,
        purpose,
        consumedAt: null,
        expiresAt: { $gt: new Date() }
    });

    if (!record) {
        return {
            success: false,
            message: "OTP expired or not found. Request a new OTP."
        };
    }

    if (record.attempts >= PROFILE_OTP_MAX_ATTEMPTS) {
        await profileOtps.deleteOne({ _id: record._id });

        return {
            success: false,
            message: "Maximum OTP attempts exceeded. Request a new OTP."
        };
    }

    const expected = Buffer.from(record.otpHash, "hex");
    const supplied = Buffer.from(hashProfileOtp(cleanCode), "hex");

    const matches =
        expected.length === supplied.length &&
        crypto.timingSafeEqual(expected, supplied);

    if (!matches) {
        const attempts = record.attempts + 1;

        await profileOtps.updateOne(
            { _id: record._id },
            { $set: { attempts } }
        );

        return {
            success: false,
            message: attempts >= PROFILE_OTP_MAX_ATTEMPTS
                ? "Maximum OTP attempts exceeded. Request a new OTP."
                : `Incorrect OTP. ${PROFILE_OTP_MAX_ATTEMPTS - attempts} attempt(s) remaining.`
        };
    }

    return {
        success: true,
        record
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
async function uploadProfilePhoto(photo) {
    const value = String(photo || "").trim();

    if (!value) return "";

    const cloudName = String(
        process.env.PROFILE_CLOUDINARY_CLOUD_NAME || ""
    ).trim();

    const cloudinaryPrefix =
        `https://res.cloudinary.com/${cloudName}/image/upload/`;

    // Already a Cloudinary URL
    if (
        cloudName &&
        value.toLowerCase().startsWith(
            cloudinaryPrefix.toLowerCase()
        )
    ) {
        return value;
    }

    if (!isValidAndroidPhoto(value)) {
        throw new Error("Invalid profile photo format.");
    }

    const result = await profileCloudinary.uploader.upload(value, {
        folder: "docu_easy/profile_photos",
        resource_type: "image"
    });

    if (!result || !result.secure_url) {
        throw new Error("Cloudinary upload failed.");
    }

    return result.secure_url;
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
        const isDeletedAccount = deletedMatches.length === 1;

        const accountStatus = isDeletedAccount
            ? "ACCOUNT_HOLD"
            : "ACTIVE";

        const now = new Date();

        // ======================================
        // HASH PASSWORD
        // ======================================
        const photoUrl = finalPhoto
            ? await uploadProfilePhoto(finalPhoto)
            : "";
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
            photo: photoUrl,

            blocked: false,
            status: accountStatus,

            failedAttempts: 0,
            lockUntil: null,

            holdReason: isDeletedAccount
                ? "Previously deleted account matched. Admin approval required."
                : "",
            walletBalancePaise: 0,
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
// SHARED LOGIN LOGIC
async function handleLogin(req, res, options = {}) {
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

            if (!refreshedUser || !isAccountActive(refreshedUser)) {
                return res.status(403).json({
                    success: false,
                    status: refreshedUser?.status || currentStatus,
                    message: "Your account is not active. Please contact admin."
                });
            }

            await logSecurity({
                event: "LOGIN_SUCCESS",
                identifier: userIdentifier,
                gmail: refreshedUser.gmail,
                number: refreshedUser.number,
                name: refreshedUser.name,
                userId: user._id,
                ip: req.ip,
                userAgent: req.get("user-agent") || "",
                message: "Login successful after timed account activation."
            });

            return res.json({
                success: true,
                message: "Login successful.",
                user: safeUser(refreshedUser),
                ...(options.issueAppToken
                    ? { accessToken: await createProfileToken(refreshedUser) }
                    : {})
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

        if (!activeUser || !isAccountActive(activeUser)) {
            return res.status(403).json({
                success: false,
                status: activeUser?.status || "INACTIVE",
                message: "Your account is not active. Please contact admin."
            });
        }

        await logSecurity({
            event: "LOGIN_SUCCESS",
            identifier: userIdentifier,
            gmail: activeUser.gmail,
            number: activeUser.number,
            name: activeUser.name,
            userId: user._id,
            ip: req.ip,
            userAgent: req.get("user-agent") || "",
            message: "Login successful."
        });

        return res.json({
            success: true,
            message: "Login successful.",
            user: safeUser(activeUser),
            ...(options.issueAppToken
                ? { accessToken: await createProfileToken(activeUser) }
                : {})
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
app.post("/api/app/login", loginLimiter, async (req, res) => {
    try {
        const valid = await consumeCaptchaTicket(
            req,
            res,
            "login"
        );

        if (!valid) return;

        return await handleLogin(req, res, {
            issueAppToken: true
        });

    } catch (error) {
        console.error("Android login route error:", error);

        return res.status(500).json({
            success: false,
            message: "Login failed."
        });
    }
});

/* ANDROID SESSION VALIDATION */
app.get("/api/app/session", requireAppUser, (req, res) => {
    return res.json({
        success: true,
        message: "Session is active."
    });
});
// ==========================================
// INTERNAL SESSION VERIFICATION
// FAMILY AADHAAR SERVER
// ==========================================

function requireInternalAuthKey(req, res, next) {
    const configuredKey = String(
        process.env.FAMILY_AADHAAR_INTERNAL_KEY || ""
    );

    const suppliedKey = String(
        req.get("x-internal-key") || ""
    );

    if (
        configuredKey.length < 32 ||
        suppliedKey.length !== configuredKey.length
    ) {
        return res.status(401).json({
            success: false,
            message: "Internal authentication failed."
        });
    }

    const expected = Buffer.from(configuredKey);
    const supplied = Buffer.from(suppliedKey);

    if (
        expected.length !== supplied.length ||
        !crypto.timingSafeEqual(expected, supplied)
    ) {
        return res.status(401).json({
            success: false,
            message: "Internal authentication failed."
        });
    }

    next();
}

app.get(
    "/api/internal/family-aadhaar/verify-session",
    requireInternalAuthKey,
    requireAppUser,
    (req, res) => {
        return res.json({
            success: true,
            user: {
                id: String(req.appUser._id)
            }
        });
    }
);
// ==========================================
// INTERNAL SESSION VERIFICATION
// AADHAAR NUMBER UPDATE SERVER
// ==========================================

function requireAadhaarNumberUpdateAuthKey(req, res, next) {

    const requestId = crypto.randomUUID();

    const configuredKey = String(
        process.env.AADHAAR_NUMBER_UPDATE_AUTH_KEY || ""
    ).trim();

    const suppliedKey = String(
        req.get("x-internal-key") || ""
    ).trim();

    console.log("======================================");
    console.log("[ANU AUTH] INTERNAL REQUEST RECEIVED");
    console.log(`[ANU AUTH] id=${requestId}`);
    console.log(`[ANU AUTH] method=${req.method}`);
    console.log(`[ANU AUTH] path=${req.originalUrl}`);

    console.log(
        `[ANU AUTH] configuredPresent=${Boolean(configuredKey)}`
    );

    console.log(
        `[ANU AUTH] suppliedPresent=${Boolean(suppliedKey)}`
    );

    console.log(
        `[ANU AUTH] configuredLength=${configuredKey.length}`
    );

    console.log(
        `[ANU AUTH] suppliedLength=${suppliedKey.length}`
    );

    // STEP 1: KEY PRESENCE AND LENGTH CHECK

    if (
        configuredKey.length < 32 ||
        suppliedKey.length !== configuredKey.length
    ) {

        console.error(
            `[ANU AUTH] id=${requestId} result=REJECTED reason=KEY_LENGTH_OR_MISSING`
        );

        return res.status(401).json({
            success: false,
            message: "Internal authentication failed."
        });
    }

    // STEP 2: TIMING SAFE KEY COMPARISON

    const expected = Buffer.from(configuredKey, "utf8");
    const supplied = Buffer.from(suppliedKey, "utf8");

    const matched =
        expected.length === supplied.length &&
        crypto.timingSafeEqual(expected, supplied);

    if (!matched) {

        console.error(
            `[ANU AUTH] id=${requestId} result=REJECTED reason=KEY_MISMATCH`
        );

        return res.status(401).json({
            success: false,
            message: "Internal authentication failed."
        });
    }

    // STEP 3: SUCCESS

    console.log(
        `[ANU AUTH] id=${requestId} result=KEY_MATCHED`
    );

    console.log(
        `[ANU AUTH] id=${requestId} result=ACCESS_GRANTED`
    );

    console.log("======================================");

    next();
}

app.get(
    "/api/internal/aadhaar-number-update/verify-session",

    (req, res, next) => {
        console.log(
            "[ANU VERIFY] stage=REQUEST_RECEIVED"
        );
        next();
    },

    requireAadhaarNumberUpdateAuthKey,

    (req, res, next) => {
        console.log(
            "[ANU VERIFY] stage=INTERNAL_KEY_PASSED"
        );
        next();
    },

    requireAppUser,

    (req, res) => {
        console.log(
            "[ANU VERIFY] stage=SESSION_VERIFIED"
        );

        return res.json({
            success: true,
            user: {
                id: String(req.appUser._id),
                name: String(req.appUser.name || "")
            }
        });
    }
);
/* ANDROID LOGOUT - REVOKE ONLY THE CURRENT TOKEN */
app.post("/api/app/logout", requireAppUser, async (req, res) => {
    try {
        const tokenVersion = Number(req.appTokenPayload?.ver || 0);

        const result = await users.updateOne(
            {
                _id: req.appUser._id,
                tokenVersion: { $in: [tokenVersion, null] }
            },
            {
                $inc: { tokenVersion: 1 },
                $set: { lastAppLogoutAt: new Date() }
            }
        );

        if (result.matchedCount !== 1) {
            return res.status(401).json({
                success: false,
                message: "This device session is no longer active."
            });
        }

        await logSecurity({
            event: "APP_LOGOUT",
            identifier: getIdentifier(req.appUser),
            gmail: req.appUser.gmail,
            number: req.appUser.number,
            name: req.appUser.name,
            userId: req.appUser._id,
            ip: req.ip,
            userAgent: req.get("user-agent") || "",
            message: "User logged out from the current Android device."
        });

        return res.json({
            success: true,
            message: "Logged out from this device."
        });

    } catch (error) {
        console.error("Android logout error:", error);

        return res.status(500).json({
            success: false,
            message: "Logout failed."
        });
    }
});
// GET LATEST PROFILE FROM MONGODB
app.get("/api/app/profile", requireAppUser, async (req, res) => {
    try {
        const latestUser = await users.findOne({
            _id: req.appUser._id
        });

        if (!latestUser || !isAccountActive(latestUser)) {
            return res.status(403).json({
                success: false,
                message: "Account is not active."
            });
        }

        return res.json({
            success: true,
            user: safeUser(latestUser)
        });

    } catch (error) {
        console.error("Get profile error:", error);

        return res.status(500).json({
            success: false,
            message: "Unable to load profile."
        });
    }
});
// UPDATE PROFILE PHOTO
app.post("/api/app/profile/photo", requireAppUser, async (req, res) => {
    try {
        const photo = req.body.photo;
        const photoUrl = await uploadProfilePhoto(photo);
        if (!isValidAndroidPhoto(photo)) {
            return res.status(400).json({
                success: false,
                message: "Invalid photo. Please select a valid JPG, PNG or WEBP image."
            });
        }

        const result = await users.updateOne(
            { _id: req.appUser._id },
            {
                $set: {
                    photo: photoUrl,
                    photoUpdatedAt: new Date()
                }
            }
        );

        if (result.matchedCount !== 1) {
            return res.status(404).json({
                success: false,
                message: "Account not found."
            });
        }

        await logSecurity({
            event: "PROFILE_PHOTO_UPDATED",
            identifier: getIdentifier(req.appUser),
            gmail: req.appUser.gmail,
            number: req.appUser.number,
            name: req.appUser.name,
            userId: req.appUser._id,
            ip: req.ip,
            userAgent: req.get("user-agent") || "",
            message: "Profile photo updated successfully."
        });

        return res.json({
            success: true,
            message: "Profile photo updated successfully.",
            photo: photoUrl
        });

    } catch (error) {
        console.error("Photo update error:", error);

        return res.status(500).json({
            success: false,
            message: "Photo update failed."
        });
    }
});
// REQUEST GMAIL CHANGE OTP
// ==========================================
// STEP 1: VERIFY GOOGLE ID TOKEN
// ==========================================
app.post("/api/app/profile/gmail/google-verify", profileOtpLimiter, requireAppUser, async (req, res) => {
    try {
        const webClientId = process.env.GOOGLE_WEB_CLIENT_ID;
        const idToken = String(req.body.idToken || "");

        if (!webClientId) {
            return res.status(503).json({
                success: false,
                message: "Google verification is not configured."
            });
        }

        if (!idToken || idToken.length > 10000) {
            return res.status(400).json({
                success: false,
                message: "Google ID Token is required."
            });
        }

        const ticket = await googleAuthClient.verifyIdToken({
            idToken,
            audience: webClientId
        });

        const payload = ticket.getPayload();

        if (
            !payload ||
            payload.email_verified !== true ||
            !payload.email ||
            !payload.sub
        ) {
            return res.status(401).json({
                success: false,
                message: "Google account verification failed."
            });
        }

        const googleEmail = String(payload.email)
            .trim()
            .toLowerCase();

        const currentEmail = String(req.appUser.gmail || "")
            .trim()
            .toLowerCase();

        if (googleEmail !== currentEmail) {
            return res.status(403).json({
                success: false,
                message: "Selected Google account does not match your current DOCU EASY Gmail."
            });
        }

        const grantToken = crypto.randomBytes(32).toString("hex");
        const now = new Date();

        await gmailChangeGrants.insertOne({
            tokenHash: hashGmailGrant(grantToken),
            userId: req.appUser._id,
            googleSub: payload.sub,
            googleEmail,
            createdAt: now,
            expiresAt: new Date(
                now.getTime() + GMAIL_CHANGE_GRANT_LIFETIME
            ),
            consumedAt: null
        });

        await logSecurity({
            event: "PROFILE_GMAIL_GOOGLE_VERIFIED",
            identifier: googleEmail,
            gmail: googleEmail,
            number: req.appUser.number,
            name: req.appUser.name,
            userId: req.appUser._id,
            ip: req.ip,
            userAgent: req.get("user-agent") || "",
            message: "Current Gmail verified through Google ID Token."
        });

        return res.json({
            success: true,
            message: "Current Gmail verified successfully.",
            gmailGrant: grantToken,
            gmail: googleEmail
        });

    } catch (error) {
        console.error("Google Gmail verification error:", error.message);

        return res.status(401).json({
            success: false,
            message: "Google account verification failed. Please try again."
        });
    }
});
// ==========================================
// STEP 2: SEND OTP TO NEW GMAIL
// ==========================================
app.post("/api/app/profile/gmail/request-otp", profileOtpLimiter, requireAppUser, async (req, res) => {
    try {
        const grantToken = String(req.body.gmailGrant || "");
        const newGmail = String(req.body.newGmail || "")
            .trim()
            .toLowerCase();

        if (
            !/^[a-f0-9]{64}$/.test(grantToken) ||
            !/^[a-z0-9._%+-]+@gmail\.com$/i.test(newGmail)
        ) {
            return res.status(400).json({
                success: false,
                message: "Enter a valid new Gmail address."
            });
        }

        const tokenHash = hashGmailGrant(grantToken);

        const grant = await gmailChangeGrants.findOne({
            tokenHash,
            userId: req.appUser._id,
            consumedAt: null,
            expiresAt: { $gt: new Date() }
        });

        if (!grant) {
            return res.status(401).json({
                success: false,
                message: "Google verification expired. Verify your current Gmail again."
            });
        }

        const currentGmail = String(req.appUser.gmail || "")
            .trim()
            .toLowerCase();

        if (grant.googleEmail !== currentGmail) {
            return res.status(403).json({
                success: false,
                message: "Current Gmail verification is no longer valid."
            });
        }

        if (newGmail === currentGmail) {
            return res.status(400).json({
                success: false,
                message: "New Gmail must be different."
            });
        }

        const duplicate = await users.findOne({
            gmail: {
                $regex: "^" + escapeRegex(newGmail) + "$",
                $options: "i"
            },
            _id: { $ne: req.appUser._id }
        });

        if (duplicate) {
            return res.status(409).json({
                success: false,
                message: "This Gmail is already used by another account."
            });
        }

        const result = await createProfileOtp(
            req.appUser,
            "GMAIL_CHANGE",
            newGmail,
            {
                pendingGmail: newGmail,
                oldGmail: currentGmail,
                gmailGrantHash: tokenHash
            }
        );

        if (!result.success) {
            return res.status(429).json(result);
        }

        return res.json(result);

    } catch (error) {
        console.error("New Gmail OTP request error:", error);

        return res.status(503).json({
            success: false,
            message: "Unable to send OTP. Check email service configuration."
        });
    }
});
// ==========================================
// STEP 3: VERIFY OTP ONLY
// DOES NOT UPDATE GMAIL
// ==========================================
app.post("/api/app/profile/gmail/verify-otp", requireAppUser, async (req, res) => {
    try {
        const result = await verifyProfileOtp(
            req.appUser,
            "GMAIL_CHANGE",
            req.body.otp
        );

        if (!result.success) {
            return res.status(400).json(result);
        }

        const record = result.record;

        if (
            !record.pendingGmail ||
            !record.oldGmail ||
            !record.gmailGrantHash
        ) {
            return res.status(400).json({
                success: false,
                message: "Gmail change request is invalid."
            });
        }

        const grant = await gmailChangeGrants.findOne({
            tokenHash: record.gmailGrantHash,
            userId: req.appUser._id,
            consumedAt: null,
            expiresAt: { $gt: new Date() }
        });

        if (!grant) {
            return res.status(401).json({
                success: false,
                message: "Google verification expired. Start again."
            });
        }

        const updated = await profileOtps.updateOne(
            {
                _id: record._id,
                consumedAt: null,
                expiresAt: { $gt: new Date() }
            },
            {
                $set: {
                    verifiedAt: new Date()
                }
            }
        );

        if (updated.modifiedCount !== 1) {
            return res.status(400).json({
                success: false,
                message: "OTP verification could not be completed."
            });
        }

        return res.json({
            success: true,
            verified: true,
            confirmRequired: true,
            message: "OTP verified. Confirm to change your Gmail."
        });

    } catch (error) {
        console.error("Gmail OTP verification error:", error);

        return res.status(500).json({
            success: false,
            message: "Gmail OTP verification failed."
        });
    }
});
// ==========================================
// STEP 4: FINAL CONFIRM AND UPDATE GMAIL
// ==========================================
app.post("/api/app/profile/gmail/confirm", requireAppUser, async (req, res) => {
    try {
        const record = await profileOtps.findOne({
            userId: req.appUser._id,
            purpose: "GMAIL_CHANGE",
            consumedAt: null,
            verifiedAt: { $exists: true },
            expiresAt: { $gt: new Date() }
        });

        if (!record) {
            return res.status(400).json({
                success: false,
                message: "Verified Gmail request not found. Verify OTP again."
            });
        }

        const oldGmail = String(record.oldGmail || "")
            .trim()
            .toLowerCase();

        const newGmail = String(record.pendingGmail || "")
            .trim()
            .toLowerCase();

        if (
            !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(oldGmail) ||
            !/^[a-z0-9._%+-]+@gmail\.com$/i.test(newGmail)
        ) {
            return res.status(400).json({
                success: false,
                message: "Gmail change request is invalid."
            });
        }

        const grant = await gmailChangeGrants.findOne({
            tokenHash: record.gmailGrantHash,
            userId: req.appUser._id,
            consumedAt: null,
            expiresAt: { $gt: new Date() }
        });

        if (!grant || grant.googleEmail !== oldGmail) {
            return res.status(401).json({
                success: false,
                message: "Google verification expired. Start again."
            });
        }

        if (
            String(req.appUser.gmail || "").toLowerCase() !== oldGmail
        ) {
            return res.status(409).json({
                success: false,
                message: "Your current Gmail has changed. Start again."
            });
        }

        // Atomic condition prevents changing an account
        // whose Gmail has already changed.
        const update = await users.updateOne(
            {
                _id: req.appUser._id,
                gmail: req.appUser.gmail,
                status: "ACTIVE",
                blocked: { $nin: [true, "true"] }
            },
            {
                $set: {
                    gmail: newGmail,
                    gmailUpdatedAt: new Date()
                }
            }
        );

        if (update.matchedCount !== 1) {
            return res.status(409).json({
                success: false,
                message: "Account changed or is no longer active. Please reload your profile."
            });
        }

        const now = new Date();

        await profileOtps.updateOne(
            { _id: record._id, consumedAt: null },
            { $set: { consumedAt: now } }
        );

        await gmailChangeGrants.updateOne(
            {
                tokenHash: record.gmailGrantHash,
                consumedAt: null
            },
            { $set: { consumedAt: now } }
        );

        await logSecurity({
            event: "PROFILE_GMAIL_UPDATED",
            identifier: newGmail,
            gmail: newGmail,
            number: req.appUser.number,
            name: req.appUser.name,
            userId: req.appUser._id,
            ip: req.ip,
            userAgent: req.get("user-agent") || "",
            message: "Gmail changed after Google verification, OTP verification and explicit confirmation."
        });

        await sendProfileSecurityAlert(
            oldGmail,
            "Gmail address changed",
            req,
            `New Gmail address: ${newGmail}`
        );

        return res.json({
            success: true,
            message: "Gmail updated successfully.",
            gmail: newGmail
        });

    } catch (error) {
        if (error.code === 11000) {
            return res.status(409).json({
                success: false,
                message: "This Gmail is already registered."
            });
        }

        console.error("Gmail confirmation error:", error);

        return res.status(500).json({
            success: false,
            message: "Gmail update failed."
        });
    }
});
// REQUEST PASSWORD CHANGE OTP
app.post("/api/app/profile/password/request-otp", profileOtpLimiter, requireAppUser, async (req, res) => {
    try {
        const currentPassword = String(
            req.body.currentPassword || ""
        );

        const newPassword = String(
            req.body.newPassword || ""
        );

        const confirmPassword = String(
            req.body.confirmPassword || ""
        );

        if (
            !currentPassword ||
            !newPassword ||
            !confirmPassword
        ) {
            return res.status(400).json({
                success: false,
                message: "Fill all password fields."
            });
        }

        const currentMatches = await bcrypt.compare(
            currentPassword,
            String(req.appUser.password || "")
        );

        if (!currentMatches) {
            return res.status(401).json({
                success: false,
                message: "Current password is incorrect."
            });
        }

        if (newPassword.length < 6) {
            return res.status(400).json({
                success: false,
                message: "New password must be at least 6 characters."
            });
        }

        if (newPassword !== confirmPassword) {
            return res.status(400).json({
                success: false,
                message: "New password and confirm password do not match."
            });
        }

        if (newPassword === currentPassword) {
            return res.status(400).json({
                success: false,
                message: "New password must be different from current password."
            });
        }

        const pendingPasswordHash = await bcrypt.hash(
            newPassword,
            12
        );

        const result = await createProfileOtp(
            req.appUser,
            "PASSWORD_CHANGE",
            req.appUser.gmail,
            { pendingPasswordHash }
        );

        if (!result.success) {
            return res.status(429).json(result);
        }

        return res.json(result);

    } catch (error) {
        console.error("Password OTP request error:", error.message);

        return res.status(503).json({
            success: false,
            message: "Unable to send OTP. Check email service configuration."
        });
    }
});
// VERIFY PASSWORD OTP AND UPDATE PASSWORD
app.post("/api/app/profile/password/verify-otp", requireAppUser, async (req, res) => {
    try {
        const result = await verifyProfileOtp(
            req.appUser,
            "PASSWORD_CHANGE",
            req.body.otp
        );

        if (!result.success) {
            return res.status(400).json(result);
        }

        const record = result.record;

        if (
            typeof record.pendingPasswordHash !== "string" ||
            !record.pendingPasswordHash.startsWith("$2")
        ) {
            return res.status(400).json({
                success: false,
                message: "Password change request is invalid. Request a new OTP."
            });
        }

        const update = await users.updateOne(
            { _id: req.appUser._id },
            {
                $set: {
                    password: record.pendingPasswordHash,
                    passwordUpdatedAt: new Date()
                }
            }
        );

        if (update.matchedCount !== 1) {
            return res.status(404).json({
                success: false,
                message: "Account not found."
            });
        }

        await profileOtps.updateOne(
            { _id: record._id },
            { $set: { consumedAt: new Date() } }
        );

        await logSecurity({
            event: "PROFILE_PASSWORD_UPDATED",
            identifier: getIdentifier(req.appUser),
            gmail: req.appUser.gmail,
            number: req.appUser.number,
            name: req.appUser.name,
            userId: req.appUser._id,
            ip: req.ip,
            userAgent: req.get("user-agent") || "",
            message: "Account password changed successfully."
        });

        await sendProfileSecurityAlert(
            req.appUser.gmail,
            "Password changed",
            req,
            "Your DOCU EASY account password was changed successfully."
        );

        return res.json({
            success: true,
            message: "Password updated successfully."
        });

    } catch (error) {
        console.error("Password verification error:", error);

        return res.status(500).json({
            success: false,
            message: "Password update failed."
        });
    }
});
// ==========================================
// ANDROID WALLET BALANCE
// ACTUAL + RESERVED + AVAILABLE
// ==========================================

app.get("/api/app/wallet", requireAppUser, async (req, res) => {
    try {
        const user = await users.findOne({
            _id: req.appUser._id
        });

        if (!user || !isAccountActive(user)) {
            return res.status(403).json({
                success: false,
                message: "Account is not active."
            });
        }

        const balancePaise = Math.max(
            0,
            Number(user.walletBalancePaise || 0)
        );

        const reservedBalancePaise = Math.max(
            0,
            Number(user.walletReservedPaise || 0)
        );

        const availableBalancePaise = Math.max(
            0,
            balancePaise - reservedBalancePaise
        );

        return res.json({
            success: true,
            currency: "INR",
            currencySymbol: "₹",

            // Actual money in wallet
            walletBalancePaise: balancePaise,
            walletBalance: balancePaise / 100,
            formattedBalance: `₹${(balancePaise / 100).toFixed(2)}`,

            // Money held for pending applications
            reservedBalancePaise,
            reservedBalance: reservedBalancePaise / 100,
            formattedReservedBalance:
                `₹${(reservedBalancePaise / 100).toFixed(2)}`,

            // Money available for new spending
            availableBalancePaise,
            availableBalance: availableBalancePaise / 100,
            formattedAvailableBalance:
                `₹${(availableBalancePaise / 100).toFixed(2)}`
        });

    } catch (error) {
        console.error("Wallet balance error:", error);

        return res.status(500).json({
            success: false,
            message: "Unable to load wallet balance."
        });
    }
});
// ==========================================
// INTERNAL WALLET CREDIT
// TRANSACTION SERVER ONLY
// ==========================================

function verifyWalletCreditSecret(suppliedSecret) {
    const configuredSecret = String(
        process.env.WALLET_CREDIT_SECRET || ""
    );

    const supplied = String(suppliedSecret || "");

    if (
        configuredSecret.length < 32 ||
        supplied.length !== configuredSecret.length
    ) {
        return false;
    }

    const expectedBuffer = Buffer.from(configuredSecret);
    const suppliedBuffer = Buffer.from(supplied);

    return (
        expectedBuffer.length === suppliedBuffer.length &&
        crypto.timingSafeEqual(expectedBuffer, suppliedBuffer)
    );
}

function verifyPanWalletSecret(suppliedSecret) {
    const expected = process.env.PAN_WALLET_SECRET;

    if (
        typeof expected !== "string" ||
        expected.length < 32 ||
        typeof suppliedSecret !== "string"
    ) {
        return false;
    }

    const expectedBuffer = Buffer.from(expected);
    const suppliedBuffer = Buffer.from(suppliedSecret);

    return (
        expectedBuffer.length === suppliedBuffer.length &&
        crypto.timingSafeEqual(expectedBuffer, suppliedBuffer)
    );
}
// ==========================================
// WALLET RESERVATION SYSTEM
// Aadhaar Number Update - ₹100
// ==========================================

const AADHAAR_NUMBER_UPDATE_FEE_PAISE = 10000;

function getWalletUserId(userId) {
    if (!ObjectId.isValid(String(userId || ""))) {
        return null;
    }

    return new ObjectId(String(userId));
}

function validAadhaarUpdateTransactionId(transactionId) {
    return /^AADHAAR_NUMBER_UPDATE_[a-zA-Z0-9_-]{5,110}$/
        .test(String(transactionId || ""));
}

function walletInternalAuth(req, res) {
    if (!verifyPanWalletSecret(req.get("x-wallet-secret"))) {
        res.status(401).json({
            success: false,
            message: "Unauthorized wallet request."
        });

        return false;
    }

    return true;
}


// ==========================================
// RESERVE ₹100
// Does NOT deduct actual wallet balance
// ==========================================

app.post("/api/internal/wallet/reserve", async (req, res) => {
    if (!walletInternalAuth(req, res)) return;

    const userId = getWalletUserId(req.body.userId);
    const transactionId = String(
        req.body.transactionId || ""
    ).trim();

    if (!userId || !validAadhaarUpdateTransactionId(transactionId)) {
        return res.status(400).json({
            success: false,
            message: "Invalid reservation details."
        });
    }

    const session = client.startSession();

    try {
        let outcome;

        await session.withTransaction(async () => {
            const existing = await walletReservations.findOne(
                { transactionId },
                { session }
            );

            if (existing) {
                if (
                    String(existing.userId) !== String(userId) ||
                    existing.amountPaise !== AADHAAR_NUMBER_UPDATE_FEE_PAISE
                ) {
                    throw new Error("RESERVATION_CONFLICT");
                }

                if (existing.status === "RESERVED") {
                    outcome = {
                        alreadyReserved: true,
                        status: "RESERVED"
                    };
                    return;
                }

                if (existing.status === "DEBITED") {
                    outcome = {
                        alreadyReserved: true,
                        status: "DEBITED"
                    };
                    return;
                }

                throw new Error("RESERVATION_ALREADY_RELEASED");
            }

            const reserveResult = await users.updateOne(
                {
                    _id: userId,

                    $expr: {
                        $gte: [
                            {
                                $subtract: [
                                    {
                                        $ifNull: [
                                            "$walletBalancePaise",
                                            0
                                        ]
                                    },
                                    {
                                        $ifNull: [
                                            "$walletReservedPaise",
                                            0
                                        ]
                                    }
                                ]
                            },
                            AADHAAR_NUMBER_UPDATE_FEE_PAISE
                        ]
                    }
                },
                {
                    $inc: {
                        walletReservedPaise:
                            AADHAAR_NUMBER_UPDATE_FEE_PAISE
                    },
                    $set: {
                        walletUpdatedAt: new Date()
                    }
                },
                { session }
            );

            if (reserveResult.modifiedCount !== 1) {
                const userExists = await users.findOne(
                    { _id: userId },
                    { session, projection: { _id: 1 } }
                );

                if (!userExists) {
                    throw new Error("USER_NOT_FOUND");
                }

                throw new Error("INSUFFICIENT_AVAILABLE_BALANCE");
            }

            await walletReservations.insertOne(
                {
                    transactionId,
                    userId,
                    amountPaise: AADHAAR_NUMBER_UPDATE_FEE_PAISE,
                    description: "Aadhaar Number Update",
                    status: "RESERVED",
                    createdAt: new Date(),
                    updatedAt: new Date()
                },
                { session }
            );

            outcome = {
                alreadyReserved: false,
                status: "RESERVED"
            };

        }, {
            readConcern: { level: "snapshot" },
            writeConcern: { w: "majority" }
        });

        return res.json({
            success: true,
            transactionId,
            amountPaise: AADHAAR_NUMBER_UPDATE_FEE_PAISE,
            status: outcome.status,
            alreadyReserved: outcome.alreadyReserved,
            message: outcome.status === "DEBITED"
                ? "This reservation was already debited."
                : "₹100 reserved successfully. Actual wallet balance unchanged."
        });

    } catch (error) {
        console.error("WALLET RESERVE ERROR:", error);

        if (error.message === "INSUFFICIENT_AVAILABLE_BALANCE") {
            return res.status(402).json({
                success: false,
                message: "Insufficient available wallet balance."
            });
        }

        if (error.message === "USER_NOT_FOUND") {
            return res.status(404).json({
                success: false,
                message: "User account not found."
            });
        }

        if (
            error.message === "RESERVATION_CONFLICT" ||
            error.message === "RESERVATION_ALREADY_RELEASED"
        ) {
            return res.status(409).json({
                success: false,
                message: error.message
            });
        }

        return res.status(500).json({
            success: false,
            message: "Wallet reservation failed."
        });

    } finally {
        await session.endSession();
    }
});


// ==========================================
// CAPTURE RESERVED ₹100
// Actual debit happens here
// ==========================================

app.post("/api/internal/wallet/capture", async (req, res) => {
    if (!walletInternalAuth(req, res)) return;

    const userId = getWalletUserId(req.body.userId);
    const transactionId = String(
        req.body.transactionId || ""
    ).trim();

    if (!userId || !validAadhaarUpdateTransactionId(transactionId)) {
        return res.status(400).json({
            success: false,
            message: "Invalid capture details."
        });
    }

    const session = client.startSession();

    try {
        let outcome;

        await session.withTransaction(async () => {
            const reservation = await walletReservations.findOne(
                { transactionId },
                { session }
            );

            if (
                !reservation ||
                String(reservation.userId) !== String(userId)
            ) {
                throw new Error("RESERVATION_NOT_FOUND");
            }

            if (
                reservation.amountPaise !==
                AADHAAR_NUMBER_UPDATE_FEE_PAISE
            ) {
                throw new Error("RESERVATION_AMOUNT_INVALID");
            }

            if (reservation.status === "DEBITED") {
                outcome = {
                    alreadyDebited: true
                };
                return;
            }

            if (reservation.status !== "RESERVED") {
                throw new Error("RESERVATION_NOT_ACTIVE");
            }

            const debitResult = await users.updateOne(
                {
                    _id: userId,
                    walletBalancePaise: {
                        $gte: AADHAAR_NUMBER_UPDATE_FEE_PAISE
                    },
                    walletReservedPaise: {
                        $gte: AADHAAR_NUMBER_UPDATE_FEE_PAISE
                    }
                },
                {
                    $inc: {
                        walletBalancePaise:
                            -AADHAAR_NUMBER_UPDATE_FEE_PAISE,

                        walletReservedPaise:
                            -AADHAAR_NUMBER_UPDATE_FEE_PAISE
                    },
                    $set: {
                        walletUpdatedAt: new Date()
                    }
                },
                { session }
            );

            if (debitResult.modifiedCount !== 1) {
                throw new Error("WALLET_CAPTURE_FAILED");
            }

            await walletDebits.insertOne(
                {
                    transactionId,
                    userId,
                    amountPaise: AADHAAR_NUMBER_UPDATE_FEE_PAISE,
                    description: "Aadhaar Number Update",
                    type: "DEBIT",
                    createdAt: new Date()
                },
                { session }
            );

            await walletReservations.updateOne(
                {
                    _id: reservation._id,
                    status: "RESERVED"
                },
                {
                    $set: {
                        status: "DEBITED",
                        debitedAt: new Date(),
                        updatedAt: new Date()
                    }
                },
                { session }
            );

            outcome = {
                alreadyDebited: false
            };

        }, {
            readConcern: { level: "snapshot" },
            writeConcern: { w: "majority" }
        });

        return res.json({
            success: true,
            transactionId,
            amountPaise: AADHAAR_NUMBER_UPDATE_FEE_PAISE,
            alreadyDebited: outcome.alreadyDebited,
            message: outcome.alreadyDebited
                ? "This reservation was already debited."
                : "Reserved ₹100 debited successfully."
        });

    } catch (error) {
        console.error("WALLET CAPTURE ERROR:", error);

        if (error.message === "RESERVATION_NOT_FOUND") {
            return res.status(404).json({
                success: false,
                message: "Wallet reservation not found."
            });
        }

        if (
            error.message === "RESERVATION_NOT_ACTIVE" ||
            error.message === "RESERVATION_AMOUNT_INVALID"
        ) {
            return res.status(409).json({
                success: false,
                message: error.message
            });
        }

        return res.status(500).json({
            success: false,
            message: "Reserved wallet debit failed."
        });

    } finally {
        await session.endSession();
    }
});


// ==========================================
// RELEASE RESERVED ₹100
// Actual wallet balance does not change
// ==========================================

app.post("/api/internal/wallet/release", async (req, res) => {
    if (!walletInternalAuth(req, res)) return;

    const userId = getWalletUserId(req.body.userId);
    const transactionId = String(
        req.body.transactionId || ""
    ).trim();

    if (!userId || !validAadhaarUpdateTransactionId(transactionId)) {
        return res.status(400).json({
            success: false,
            message: "Invalid release details."
        });
    }

    const session = client.startSession();

    try {
        let outcome;

        await session.withTransaction(async () => {
            const reservation = await walletReservations.findOne(
                { transactionId },
                { session }
            );

            if (
                !reservation ||
                String(reservation.userId) !== String(userId)
            ) {
                throw new Error("RESERVATION_NOT_FOUND");
            }

            if (reservation.status === "RELEASED") {
                outcome = {
                    alreadyReleased: true
                };
                return;
            }

            if (reservation.status === "DEBITED") {
                throw new Error("ALREADY_DEBITED");
            }

            if (reservation.status !== "RESERVED") {
                throw new Error("RESERVATION_NOT_ACTIVE");
            }

            const releaseResult = await users.updateOne(
                {
                    _id: userId,
                    walletReservedPaise: {
                        $gte: AADHAAR_NUMBER_UPDATE_FEE_PAISE
                    }
                },
                {
                    $inc: {
                        walletReservedPaise:
                            -AADHAAR_NUMBER_UPDATE_FEE_PAISE
                    },
                    $set: {
                        walletUpdatedAt: new Date()
                    }
                },
                { session }
            );

            if (releaseResult.modifiedCount !== 1) {
                throw new Error("WALLET_RELEASE_FAILED");
            }

            await walletReservations.updateOne(
                {
                    _id: reservation._id,
                    status: "RESERVED"
                },
                {
                    $set: {
                        status: "RELEASED",
                        releasedAt: new Date(),
                        updatedAt: new Date()
                    }
                },
                { session }
            );

            outcome = {
                alreadyReleased: false
            };

        }, {
            readConcern: { level: "snapshot" },
            writeConcern: { w: "majority" }
        });

        return res.json({
            success: true,
            transactionId,
            amountPaise: AADHAAR_NUMBER_UPDATE_FEE_PAISE,
            alreadyReleased: outcome.alreadyReleased,
            message: outcome.alreadyReleased
                ? "Reservation was already released."
                : "Reserved ₹100 released successfully."
        });

    } catch (error) {
        console.error("WALLET RELEASE ERROR:", error);

        if (error.message === "RESERVATION_NOT_FOUND") {
            return res.status(404).json({
                success: false,
                message: "Wallet reservation not found."
            });
        }

        if (error.message === "ALREADY_DEBITED") {
            return res.status(409).json({
                success: false,
                message: "This amount has already been debited."
            });
        }

        return res.status(500).json({
            success: false,
            message: "Wallet reservation release failed."
        });

    } finally {
        await session.endSession();
    }
});
app.post("/api/internal/wallet/debit", async (req, res) => {

    if (!verifyPanWalletSecret(req.headers["x-wallet-secret"])) {
        return res.status(401).json({
            success: false,
            message: "Unauthorized wallet request."
        });
    }

    const body = req.body || {};

    const userId = typeof body.userId === "string"
        ? body.userId.trim()
        : "";

    const transactionId = typeof body.transactionId === "string"
        ? body.transactionId.trim()
        : "";

    if (!userId || !transactionId) {
        console.error("WALLET DEBIT INVALID PAYLOAD:", {
            userIdType: typeof body.userId,
            hasUserId: Boolean(userId),
            transactionIdType: typeof body.transactionId,
            hasTransactionId: Boolean(transactionId)
        });

        return res.status(400).json({
            success: false,
            message: "Wallet debit request is missing userId or transactionId."
        });
    }

    // Determine fixed fee from transaction prefix.
    let amountPaise;
    let description;

    // NEW PAN CARD: ₹160
    if (/^PAN_[a-zA-Z0-9_-]{16,110}$/.test(transactionId)) {

        amountPaise = 16000;
        description = "New PAN Card";

        // FAMILY AADHAAR: ₹100
    } else if (
        /^FAMILY_AADHAAR_[a-zA-Z0-9_-]{5,110}$/.test(transactionId)
    ) {

        amountPaise = 10000;
        description = "Family Aadhaar";

        // AADHAAR ADDRESS UPDATE: ₹100
    } else if (/^AADHAAR_[a-zA-Z0-9_-]{5,110}$/.test(transactionId)) {

        amountPaise = 10000;
        description = "Aadhaar Address Update";

    } else {

        return res.status(400).json({
            success: false,
            message: "Invalid wallet transaction ID."
        });
    }

    const parsedUserId = ObjectId.isValid(userId)
        ? new ObjectId(userId)
        : userId;

    const session = client.startSession();

    try {

        let outcome;

        await session.withTransaction(async () => {

            const existing = await walletDebits.findOne(
                { transactionId },
                { session }
            );

            // Prevent duplicate debit.
            if (existing) {

                if (
                    String(existing.userId) !== String(parsedUserId) ||
                    existing.amountPaise !== amountPaise
                ) {
                    throw new Error("TRANSACTION_CONFLICT");
                }

                outcome = {
                    alreadyDebited: true,
                    balancePaise: null
                };

                return;
            }

            // Atomic wallet balance deduction.
            const debitResult = await users.updateOne(
                {
                    _id: parsedUserId,

                    $expr: {
                        $gte: [
                            {
                                $subtract: [
                                    {
                                        $ifNull: [
                                            "$walletBalancePaise",
                                            0
                                        ]
                                    },
                                    {
                                        $ifNull: [
                                            "$walletReservedPaise",
                                            0
                                        ]
                                    }
                                ]
                            },
                            amountPaise
                        ]
                    }
                },
                {
                    $inc: {
                        walletBalancePaise: -amountPaise
                    }
                },
                { session }
            );

            if (debitResult.modifiedCount !== 1) {

                const userExists = await users.findOne(
                    { _id: parsedUserId },
                    {
                        projection: { _id: 1 },
                        session
                    }
                );

                if (!userExists) {
                    throw new Error("USER_NOT_FOUND");
                }

                throw new Error("INSUFFICIENT_BALANCE");
            }

            // Save debit transaction.
            await walletDebits.insertOne(
                {
                    transactionId,
                    userId: parsedUserId,
                    amountPaise,
                    description,
                    type: "DEBIT",
                    createdAt: new Date()
                },
                { session }
            );

            const updatedUser = await users.findOne(
                { _id: parsedUserId },
                {
                    projection: {
                        walletBalancePaise: 1
                    },
                    session
                }
            );

            outcome = {
                alreadyDebited: false,
                balancePaise: updatedUser.walletBalancePaise
            };

        });

        return res.json({
            success: true,
            message: outcome.alreadyDebited
                ? "This transaction was already debited."
                : "Wallet debited successfully.",

            transactionId,
            amountPaise,
            amountRupees: amountPaise / 100,
            description,
            alreadyDebited: outcome.alreadyDebited,
            walletBalancePaise: outcome.balancePaise
        });

    } catch (error) {

        if (error.code === 11000) {

            const existing = await walletDebits.findOne({
                transactionId
            });

            if (
                existing &&
                String(existing.userId) === String(parsedUserId) &&
                existing.amountPaise === amountPaise
            ) {
                return res.json({
                    success: true,
                    message: "Transaction already debited.",
                    transactionId,
                    amountPaise,
                    amountRupees: amountPaise / 100,
                    alreadyDebited: true
                });
            }
        }

        if (error.message === "INSUFFICIENT_BALANCE") {
            return res.status(402).json({
                success: false,
                message: "Insufficient wallet balance."
            });
        }

        if (error.message === "USER_NOT_FOUND") {
            return res.status(404).json({
                success: false,
                message: "User account not found."
            });
        }

        if (error.message === "TRANSACTION_CONFLICT") {
            return res.status(409).json({
                success: false,
                message: "Transaction ID conflict."
            });
        }

        console.error("WALLET DEBIT ERROR:", error);

        return res.status(500).json({
            success: false,
            message: "Wallet debit failed."
        });

    } finally {

        await session.endSession();

    }
});

app.post(
    "/api/internal/wallet/credit",
    async (req, res) => {
        let session;

        try {
            if (!verifyWalletCreditSecret(
                req.get("x-wallet-secret")
            )) {
                return res.status(401).json({
                    success: false,
                    message: "Unauthorized."
                });
            }

            const transactionId = String(
                req.body.transactionId || ""
            ).trim();

            const userId = String(
                req.body.userId || ""
            ).trim();

            const amountPaise = req.body.amountPaise;

            if (
                !/^[a-zA-Z0-9_-]{8,128}$/.test(transactionId) ||
                !ObjectId.isValid(userId) ||
                !Number.isSafeInteger(amountPaise) ||
                amountPaise <= 0
            ) {
                return res.status(400).json({
                    success: false,
                    message: "Invalid wallet credit details."
                });
            }

            // Check whether this transaction was already credited.
            const existingCredit = await walletCredits.findOne({
                transactionId
            });

            if (existingCredit) {
                if (
                    String(existingCredit.userId) !== userId ||
                    existingCredit.amountPaise !== amountPaise
                ) {
                    return res.status(409).json({
                        success: false,
                        message: "Transaction ID conflict."
                    });
                }

                return res.json({
                    success: true,
                    alreadyCredited: true,
                    transactionId,
                    message: "This transaction was already credited."
                });
            }

            session = client.startSession();

            let finalBalancePaise = null;

            await session.withTransaction(async () => {
                // Unique transaction ID prevents duplicate credits.
                await walletCredits.insertOne({
                    transactionId,
                    userId,
                    amountPaise,
                    status: "CREDITED",
                    createdAt: new Date()
                }, { session });

                const update = await users.updateOne(
                    {
                        _id: new ObjectId(userId)
                    },
                    {
                        $inc: {
                            walletBalancePaise: amountPaise
                        },
                        $set: {
                            walletUpdatedAt: new Date()
                        }
                    },
                    { session }
                );

                if (update.matchedCount !== 1) {
                    throw new Error("WALLET_USER_NOT_FOUND");
                }

                const updatedUser = await users.findOne(
                    {
                        _id: new ObjectId(userId)
                    },
                    {
                        session,
                        projection: {
                            walletBalancePaise: 1
                        }
                    }
                );

                finalBalancePaise =
                    updatedUser.walletBalancePaise;
            }, {
                readConcern: { level: "snapshot" },
                writeConcern: { w: "majority" }
            });

            return res.json({
                success: true,
                alreadyCredited: false,
                transactionId,
                amountPaise,
                walletBalancePaise: finalBalancePaise,
                walletBalance: finalBalancePaise / 100,
                message: "Wallet credited successfully."
            });

        } catch (error) {
            // A concurrent request may have inserted the same transaction.
            if (error.code === 11000) {
                try {
                    const existing = await walletCredits.findOne({
                        transactionId: String(
                            req.body.transactionId || ""
                        ).trim()
                    });

                    if (
                        existing &&
                        String(existing.userId) ===
                        String(req.body.userId || "") &&
                        existing.amountPaise === req.body.amountPaise
                    ) {
                        return res.json({
                            success: true,
                            alreadyCredited: true,
                            transactionId: existing.transactionId,
                            message: "This transaction was already credited."
                        });
                    }
                } catch (lookupError) {
                    console.error(
                        "Wallet duplicate lookup error:",
                        lookupError.message
                    );
                }

                return res.status(409).json({
                    success: false,
                    message: "Duplicate transaction or transaction conflict."
                });
            }

            if (error.message === "WALLET_USER_NOT_FOUND") {
                return res.status(404).json({
                    success: false,
                    message: "Wallet user not found."
                });
            }

            console.error("Wallet credit error:", error);

            return res.status(500).json({
                success: false,
                message: "Wallet credit failed."
            });

        } finally {
            if (session) {
                await session.endSession();
            }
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
        if (!PROFILE_TOKEN_SECRET || PROFILE_TOKEN_SECRET.length < 32) {
            throw new Error(
                "PROFILE_TOKEN_SECRET is missing or too short. Use at least 32 characters."
            );
        }
        if (
            !process.env.PAN_WALLET_SECRET ||
            process.env.PAN_WALLET_SECRET.length < 32
        ) {
            throw new Error(
                "PAN_WALLET_SECRET is missing or too short."
            );
        }
        const dbName = process.env.DB_NAME || "docu_easy";

        // MAIN DATABASE

        await client.connect();

        db = client.db(dbName);

        users = db.collection("users");
        securityLogs = db.collection("security_logs");
        walletCredits = db.collection("wallet_credits");
        // WALLET CREDIT LEDGER

        walletDebits = db.collection("wallet_debits");
        walletReservations = db.collection("wallet_reservations");

        await walletReservations.createIndex(
            { transactionId: 1 },
            {
                unique: true,
                name: "unique_wallet_reservation_transaction"
            }
        );

        await walletReservations.createIndex(
            { userId: 1, status: 1 },
            {
                name: "wallet_reservation_user_status"
            }
        );

        console.log("Wallet Reservation System: ENABLED");
        await walletCredits.createIndex(
            { transactionId: 1 },
            {
                unique: true,
                name: "unique_wallet_transaction_id"
            }
        );

        await walletCredits.createIndex(
            { userId: 1, createdAt: -1 },
            {
                name: "wallet_user_history"
            }
        );
        // panApplications = db.collection("pan_applications");
        // await panApplications.createIndex(
        //     { applicationId: 1 },
        //     {
        //         unique: true,
        //         name: "unique_pan_application_id"
        //     }
        //);

        // await panApplications.createIndex(
        //     { userId: 1, requestId: 1 },
        //     {
        //         unique: true,
        //         name: "unique_pan_user_request"
        //     }
        // );

        await walletDebits.createIndex(
            { transactionId: 1 },
            {
                unique: true,
                name: "unique_wallet_debit_transaction"
            }
        );

        await walletDebits.createIndex(
            { userId: 1, createdAt: -1 },
            {
                name: "wallet_debit_user_history"
            }
        );
        console.log("Wallet Credit Ledger: ENABLED");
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
        const grantCollections = await db.listCollections(
            { name: "gmail_change_grants" },
            { nameOnly: true }
        ).toArray();

        if (grantCollections.length === 0) {
            await db.createCollection("gmail_change_grants");
        }

        gmailChangeGrants = db.collection("gmail_change_grants");

        await gmailChangeGrants.createIndex(
            { tokenHash: 1 },
            { unique: true, name: "gmail_grant_token_hash" }
        );

        await gmailChangeGrants.createIndex(
            { expiresAt: 1 },
            { expireAfterSeconds: 0, name: "gmail_grant_expiry" }
        );
        // PROFILE OTP COLLECTION
        const profileOtpCollections = await db.listCollections(
            { name: "profile_otps" },
            { nameOnly: true }
        ).toArray();

        if (profileOtpCollections.length === 0) {
            await db.createCollection("profile_otps");
        }

        profileOtps = db.collection("profile_otps");

        await profileOtps.createIndex(
            { userId: 1, purpose: 1 },
            { name: "profile_otp_user_purpose" }
        );

        await profileOtps.createIndex(
            { expiresAt: 1 },
            {
                expireAfterSeconds: 0,
                name: "profile_otp_expiry"
            }
        );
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