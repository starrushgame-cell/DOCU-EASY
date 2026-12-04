
const express = require("express");
const path = require("path");

const app = express();

const PORT = process.env.PORT || 3000;

const PC_API_URL = process.env.PC_API_URL;
const PC_API_KEY = process.env.PC_API_KEY;

app.disable("x-powered-by");
app.use(express.json({ limit: "8mb" }));

if (!PC_API_URL || !PC_API_KEY) {
    throw new Error("PC_API_URL and PC_API_KEY required");
}

const BASE_URL = PC_API_URL.replace(/\/+$/, "");

// Website
app.use(express.static(path.join(__dirname, "public")));

// Health
app.get("/health", (req, res) => {
    res.json({
        success: true,
        server: "1ST RENDER",
        database: "PC DOCUMENT USER JSON"
    });
});

// Register and Login proxy
app.all(/^\/api\/(register|login)$/, async (req, res) => {
    try {
        if (!["POST"].includes(req.method)) {
            return res.status(405).json({
                success: false,
                message: "Method not allowed"
            });
        }

        const response = await fetch(
            BASE_URL + req.originalUrl,
            {
                method: "POST",
                headers: {
                    "Content-Type": "application/json",
                    "x-api-key": PC_API_KEY
                },
                body: JSON.stringify(req.body),
                signal: AbortSignal.timeout(30000)
            }
        );

        const result = await response.text();

        res.status(response.status);

        res.type(
            response.headers.get("content-type") ||
            "application/json"
        );

        res.send(result);

    } catch (error) {
        console.error("PC CONNECTION ERROR:", error);

        res.status(503).json({
            success: false,
            message: "PC Database unavailable",
            error: error.message
        });
    }
});

// Database status
app.get("/api/status", async (req, res) => {
    try {
        const response = await fetch(
            BASE_URL + "/health",
            {
                signal: AbortSignal.timeout(15000)
            }
        );

        const result = await response.json();

        res.status(response.status).json({
            success: response.ok,
            render: "CONNECTED",
            pcDatabase: result
        });

    } catch (error) {
        res.status(503).json({
            success: false,
            message: "PC Server is offline"
        });
    }
});

app.listen(PORT, "0.0.0.0", () => {
    console.log("================================");
    console.log("1ST RENDER SERVER STARTED");
    console.log("PORT:", PORT);
    console.log("PC DATABASE:", BASE_URL);
    console.log("================================");
});
