import { PrismaClient } from "@prisma/client";
import { hashPassword, comparePassword } from "../utils/password";
import { signAccessToken, signRefreshToken, verifyAccessToken, verifyRefreshToken } from "../utils/jwt";
import crypto from "crypto";
import { hash, compare } from "bcrypt";

const prisma = new PrismaClient();
const REFRESH_DAYS = Number(process.env.REFRESH_TOKEN_EXPIRES_DAYS || 30);

function randomTokenString() {
  return crypto.randomBytes(64).toString("hex");
}

export async function registerUser(email: string, password: string, name?: string) {
  const pwHash = await hashPassword(password);
  const user = await prisma.user.create({
    data: { email, passwordHash: pwHash, name }
  });
  // create email verification token (use signed jwt or a DB row). For brevity, use a signed access-like token:
  const verificationToken = signAccessToken({ sub: user.id, type: "email_verification" });
  return { user, verificationToken };
}

export async function verifyEmail(token: string) {
  const payload: any = verifyAccessToken(token);
  if (payload.type !== "email_verification") throw new Error("invalid token");
  await prisma.user.update({ where: { id: payload.sub }, data: { emailVerified: true } });
  return true;
}

export async function loginWithEmail(email: string, password: string) {
  const user = await prisma.user.findUnique({ where: { email } });
  if (!user || !user.passwordHash) throw new Error("Invalid credentials");
  const ok = await comparePassword(password, user.passwordHash);
  if (!ok) throw new Error("Invalid credentials");
  return createSessionTokens(user.id);
}

export async function createSessionTokens(userId: string) {
  const accessToken = signAccessToken({ sub: userId });
  const refreshPlain = randomTokenString();
  const refreshHash = await hash(refreshPlain, 12);

  const expiresAt = new Date(Date.now() + REFRESH_DAYS * 24 * 60 * 60 * 1000);

  const dbToken = await prisma.refreshToken.create({
    data: {
      tokenHash: refreshHash,
      userId,
      expiresAt
    }
  });

  return { accessToken, refreshToken: refreshPlain, refreshTokenId: dbToken.id, expiresAt };
}

// export async function rotateRefreshToken(oldTokenPlain: string, userId: string) {
//   // Find db token by comparing hashes (we can't reverse hash so fetch candidates and compare)
//   const tokens = await prisma.refreshToken.findMany({ where: { userId }, orderBy: { createdAt: "desc" }});
//   const bcrypt = require('bcrypt');
//   let found = null;
//   for (const t of tokens) {
//     if (t.revoked) continue;
//     const ok = await bcrypt.compare(oldTokenPlain, t.tokenHash);
//     if (ok) { found = t; break; }
//   }
//   if (!found) throw new Error("Refresh token revoked or not found");
//   // revoke old and create a new one
//   await prisma.refreshToken.update({ where: { id: found.id }, data: { revoked: true } });

//   const refreshPlain = randomTokenString();
//   const refreshHash = await bcrypt.hash(refreshPlain, 12);
//   const expiresAt = new Date(Date.now() + REFRESH_DAYS * 24 * 60 * 60 * 1000);

//   const newToken = await prisma.refreshToken.create({
//     data: {
//       tokenHash: refreshHash,
//       userId,
//       expiresAt,
//       replacedById: undefined
//     }
//   });

//   // link replacedBy
//   await prisma.refreshToken.update({ where: { id: found.id }, data: { replacedById: newToken.id } });

//   const accessToken = signAccessToken({ sub: userId });
//   return { accessToken, refreshToken: refreshPlain, expiresAt };
// }

export async function revokeRefreshTokenForUser(userId: string) {
  await prisma.refreshToken.updateMany({ where: { userId }, data: { revoked: true }});
}



export async function rotateRefreshToken2(refreshTokenId: string, refreshPlain: string) {
  const dbToken = await prisma.refreshToken.findUnique({ where: { id: refreshTokenId } });
  if (!dbToken || dbToken.revoked) throw new Error("Invalid or revoked token");
  if (dbToken.expiresAt < new Date()) throw new Error("Token expired");

  const ok = await compare(refreshPlain, dbToken.tokenHash);
  if (!ok) throw new Error("Invalid token");

  // revoke old
  await prisma.refreshToken.update({ where: { id: dbToken.id }, data: { revoked: true } });

  // issue new
  return createSessionTokens(dbToken.userId);
}

export async function revokeAllUserTokens(userId: string) {
  await prisma.refreshToken.updateMany({ where: { userId }, data: { revoked: true } });
}