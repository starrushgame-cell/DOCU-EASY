const express = require("express");
const path = require("path");

const app = express();
const PORT = process.env.PORT || 3000;

app.use(express.json({ limit: "15mb" }));
app.use(express.urlencoded({ extended: true, limit: "15mb" }));

app.use(express.static(path.join(__dirname, "public")));

app.get("/health", (req, res) => {
    res.json({
        success: true,
        message: "Render server is running"
    });
});

app.all(/^\/api\/(register|login)$/, async (req, res) => {
    try {
        const pcUrl = process.env.PC_API_URL;
        const apiKey = process.env.PC_API_KEY;

        if (!pcUrl || !apiKey) {
            return res.status(500).json({
                success: false,
                message: "PC_API_URL or PC_API_KEY is missing"
            });
        }

        const endpoint = `${pcUrl.replace(/\/+$/, "")}${req.path}`;

        const response = await fetch(endpoint, {
            method: req.method,
            headers: {
                "Content-Type": "application/json",
                "x-api-key": apiKey
            },
            body: ["GET", "HEAD"].includes(req.method)
                ? undefined
                : JSON.stringify(req.body)
        });

        const data = await response.text();

        res.status(response.status);
        res.type(response.headers.get("content-type") || "application/json");
        res.send(data);

    } catch (error) {
        console.error("PC Server Connection Error:", error);

        res.status(502).json({
            success: false,
            message: "PC server is unavailable"
        });
    }
});

app.get(/.*/, (req, res) => {
    res.sendFile(path.join(__dirname, "public", "index.html"));
});

app.listen(PORT, () => {
    console.log(`Render server running on port ${PORT}`);
});
