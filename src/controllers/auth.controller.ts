import { Request, Response } from "express";
import * as authService from "../services/auth.service";
import { PrismaClient } from "@prisma/client";
import { OAuth2Client } from "google-auth-library";
import { signAccessToken } from "../utils/jwt";
import { sendVerificationEmail } from "../services/email.service";

const prisma = new PrismaClient();
const COOKIE_OPTIONS = {
  httpOnly: true,
  secure: process.env.COOKIE_SECURE === "true",
  sameSite: "lax" as const
};

export const signup = async (req: Request, res: Response) => {
  const { email, password, name } = req.body;
  try {
    const { user, verificationToken } = await authService.registerUser(email, password, name);
    const link = `${process.env.FRONTEND_URL}/verify-email?token=${verificationToken}`;
    await sendVerificationEmail(email, link);
    res.status(201).json({ message: "Signup success. Check email to verify." });
  } catch (err: any) {
    res.status(400).json({ error: err.message });
  }
};

export const signin = async (req: Request, res: Response) => {
  const { email, password } = req.body;
  try {
    const session = await authService.loginWithEmail(email, password);
    // set refresh token in httpOnly cookie
    res.cookie("refreshToken", session.refreshToken, {
      httpOnly: true,
      secure: process.env.COOKIE_SECURE === "true",
      sameSite: "lax",
      maxAge: 1000 * 60 * 60 * 24 * Number(process.env.REFRESH_TOKEN_EXPIRES_DAYS || 30)
    });
    res.cookie("refreshTokenId", session.refreshTokenId, {
      httpOnly: true,
      secure: process.env.COOKIE_SECURE === "true",
      sameSite: "lax",
      maxAge: 1000 * 60 * 60 * 24 * Number(process.env.REFRESH_TOKEN_EXPIRES_DAYS || 30)
    });
    res.json({ accessToken: session.accessToken });
  } catch (err: any) {
    res.status(401).json({ error: err.message });
  }
};

// export const refreshToken = async (req: Request, res: Response) => {
//   try {
//     const cookie = req.cookies?.refreshToken;
//     if (!cookie) return res.status(401).json({ error: "No refresh token" });
//     // find userId by scanning tokens (authService.rotateRefreshToken will check validity)
//     // For performance: you could record userId into cookie or store refresh token id; here we check DB tokens.
//     // We'll find user by comparing token hashes
//     // Fetch all tokens and compare as in service
//     // To keep controller simple, expect the client to also send userId in body (or use refresh token id)
//     // We'll try to find user by scanning all refresh tokens (inefficient but simple). Better: store token id in cookie.
//     const userId = req.body.userId;
//     if (!userId) return res.status(400).json({ error: "userId required in body for refresh" });
//     const newSession = await authService.rotateRefreshToken(cookie, userId);
//     res.cookie("refreshToken", newSession.refreshToken, { httpOnly: true,
//       secure: process.env.COOKIE_SECURE === "true",
//       sameSite: "lax",
//       maxAge: 1000 * 60 * 60 * 24 * Number(process.env.REFRESH_TOKEN_EXPIRES_DAYS || 30)
//     });
//     res.json({ accessToken: newSession.accessToken });
//   } catch (err: any) {
//     res.status(401).json({ error: err.message });
//   }
// };

export const refreshToken2 = async (req: Request, res: Response) => {
  try {
    const refreshToken = req.cookies?.refreshToken;
    const refreshTokenId = req.cookies?.refreshTokenId;

    if (!refreshToken || !refreshTokenId) {
      return res.status(401).json({ error: "No refresh token" });
    }

    const session = await authService.rotateRefreshToken2(refreshTokenId, refreshToken);

    res.cookie("refreshToken", session.refreshToken, {
      ...COOKIE_OPTIONS,
      maxAge: session.expiresAt.getTime() - Date.now()
    });
    res.cookie("refreshTokenId", session.refreshTokenId, {
      ...COOKIE_OPTIONS,
      maxAge: session.expiresAt.getTime() - Date.now()
    });

    res.json({ accessToken: session.accessToken });
  } catch (err: any) {
    res.status(401).json({ error: err.message });
  }
};

export const signout = async (req: Request, res: Response) => {
  try {
    const cookie = req.cookies?.refreshToken;
    if (cookie && req.body.userId) {
      await authService.revokeRefreshTokenForUser(req.body.userId);
    }
    res.clearCookie("refreshToken");
    res.json({ ok: true });
  } catch (err:any) {
    res.status(500).json({ error: err.message });
  }
};

const signout2 = async (req: Request, res: Response) => {
  try {
    const refreshTokenId = req.cookies?.refreshTokenId;
    if (refreshTokenId) {
      const dbToken = await prisma.refreshToken.findUnique({ where: { id: refreshTokenId } });
      if (dbToken) {
        await prisma.refreshToken.update({ where: { id: refreshTokenId }, data: { revoked: true } });
      }
    }
    res.clearCookie("refreshToken");
    res.clearCookie("refreshTokenId");
    res.json({ ok: true });
  } catch (err: any) {
    res.status(500).json({ error: err.message });
  }
};


/* --- Google OAuth --- */
const client = new OAuth2Client(process.env.GOOGLE_CLIENT_ID, process.env.GOOGLE_CLIENT_SECRET, process.env.GOOGLE_REDIRECT_URI);

export const getGoogleAuthUrl = (req: Request, res: Response) => {
  const url = client.generateAuthUrl({
    access_type: "offline",
    prompt: "consent",
    scope: ["openid", "profile", "email"]
  });
  res.json({ url });
};

export const googleCallback = async (req: Request, res: Response) => {
  try {
    const code = req.query.code as string;
    const r = await client.getToken(code);
    const idToken = r.tokens.id_token;
    if (!idToken) throw new Error("No id token from google");
    const ticket = await client.verifyIdToken({ idToken, audience: process.env.GOOGLE_CLIENT_ID });
    const payload: any = ticket.getPayload();
    if (!payload?.email) throw new Error("No email");
    // check if user exists
    let user = await prisma.user.findUnique({ where: { email: payload.email }});
    if (!user) {
      user = await prisma.user.create({
        data: {
          email: payload.email,
          name: payload.name,
          emailVerified: true,
          oauthAccounts: {
            create: { provider: "google", providerId: payload.sub }
          }
        }
      });
    } else {
      // ensure oauth account exists
      await prisma.oauthAccount.upsert({
        where: { provider_providerId: { provider: "google", providerId: payload.sub } },
        create: { provider: "google", providerId: payload.sub, userId: user.id },
        update: {}
      });
    }
    // Create session tokens
    const accessToken = signAccessToken({ sub: user.id });
    // create refresh token via service
    const session = await authService.createSessionTokens(user.id);
    res.cookie("refreshToken", session.refreshToken, { httpOnly: true, secure: process.env.COOKIE_SECURE === "true", sameSite: "lax" });

    res.cookie("refreshTokenId", session.refreshTokenId, { httpOnly: true, secure: process.env.COOKIE_SECURE === "true", sameSite: "lax" });


    // redirect to frontend with access token (or set in cookie)
    res.redirect(`${process.env.FRONTEND_URL}/oauth-success?accessToken=${accessToken}`);
  } catch (err:any) {
    res.status(400).json({ error: err.message });
  }
};
