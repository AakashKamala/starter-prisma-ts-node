import { Request, Response, NextFunction } from "express";
import { verifyAccessToken } from "../utils/jwt";
import { PrismaClient } from "@prisma/client";

const prisma = new PrismaClient();

declare global {
  namespace Express {
    interface Request {
      user?: any;
    }
  }
}

export const requireAuth = async (req: Request, res: Response, next: NextFunction) => {
  const auth = req.headers.authorization;
  if (!auth?.startsWith("Bearer ")) return res.status(401).json({ error: "No token" });
  const token = auth.split(" ")[1];
  try {
    const payload: any = verifyAccessToken(token);
    const user = await prisma.user.findUnique({ where: { id: payload.sub }});
    if (!user) return res.status(401).json({ error: "Invalid token" });
    req.user = { id: user.id, role: user.role };
    next();
  } catch (err:any) {
    res.status(401).json({ error: "Invalid token" });
  }
};
