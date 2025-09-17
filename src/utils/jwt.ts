import jwt from "jsonwebtoken";
import { config } from "process";

const ACCESS_SECRET = process.env.JWT_ACCESS_SECRET!;
const REFRESH_SECRET = process.env.JWT_REFRESH_SECRET!;
const ACCESS_EXP = process.env.ACCESS_TOKEN_EXPIRES_IN || "15m";
const REFRESH_DAYS = Number(process.env.REFRESH_TOKEN_EXPIRES_DAYS || 30);

export const signAccessToken = (payload: object) =>
  jwt.sign(payload, ACCESS_SECRET as any, { expiresIn: ACCESS_EXP as any});

export const verifyAccessToken = (token: string) =>
  jwt.verify(token, ACCESS_SECRET) as any;

export const signRefreshToken = (payload: object) =>
  jwt.sign(payload, REFRESH_SECRET, { expiresIn: `${REFRESH_DAYS}d` });

export const verifyRefreshToken = (token: string) =>
  jwt.verify(token, REFRESH_SECRET) as any;
