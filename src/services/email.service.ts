import nodemailer from "nodemailer";

const transporter = nodemailer.createTransport({
  host: process.env.SMTP_HOST,
  port: Number(process.env.SMTP_PORT || 587),
  auth: {
    user: process.env.SMTP_USER,
    pass: process.env.SMTP_PASS,
  }
});

export const sendVerificationEmail = async (to: string, link: string) => {
  await transporter.sendMail({
    from: process.env.SMTP_USER,
    to,
    subject: "Verify your email",
    html: `Click <a href="${link}">here</a> to verify your email. If you didn't sign up, ignore.`
  });
};
