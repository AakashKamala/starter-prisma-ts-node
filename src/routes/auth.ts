import express from "express";
import * as authCtrl from "../controllers/auth.controller";

const router = express.Router();

router.post("/signup", authCtrl.signup);
router.post("/signin", authCtrl.signin);
router.post("/token/refresh", authCtrl.refreshToken2);
router.post("/signout", authCtrl.signout);

// Google OAuth endpoints
router.get("/google/url", authCtrl.getGoogleAuthUrl);
router.get("/google/callback", authCtrl.googleCallback);

export default router;
