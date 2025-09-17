import express from "express";
import cookieParser from "cookie-parser";
import authRoutes from "./routes/auth";
import rateLimit from "express-rate-limit";

const app = express();
app.use(express.json());
app.use(cookieParser());

app.use(rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 100
}));

app.use("/api/auth", authRoutes);

app.get("/api/protected", (req, res) => {
  res.json({ ok: "open endpoint, use /api/protected/auth to test auth" });
});

export default app;
