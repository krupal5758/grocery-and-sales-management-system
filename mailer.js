// Optional email alerts (low stock + a test email from Settings).
// Configure with SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_PASS and ALERT_EMAIL.
// When they are not set, every function reports "not configured" and the
// rest of the app keeps working normally.

const nodemailer = require("nodemailer");

function isConfigured() {
  return Boolean(process.env.SMTP_HOST && process.env.ALERT_EMAIL);
}

let transporter = null;
function getTransporter() {
  if (!transporter) {
    const port = Number(process.env.SMTP_PORT || 587);
    transporter = nodemailer.createTransport({
      host: process.env.SMTP_HOST,
      port,
      secure: port === 465,
      auth: process.env.SMTP_USER
        ? { user: process.env.SMTP_USER, pass: process.env.SMTP_PASS }
        : undefined,
    });
  }
  return transporter;
}

function send(subject, text, callback = () => {}) {
  if (!isConfigured()) {
    return callback(new Error("SMTP not configured (set SMTP_HOST and ALERT_EMAIL)"));
  }
  getTransporter().sendMail(
    {
      from: process.env.SMTP_FROM || process.env.SMTP_USER || process.env.ALERT_EMAIL,
      to: process.env.ALERT_EMAIL,
      subject,
      text,
    },
    callback
  );
}

function sendTestEmail(callback) {
  send("Grocery store: test email", "Email alerts are working.", callback);
}

function sendLowStockAlert(items, callback) {
  const lines = items.map((i) => `- ${i.name}: ${i.stockQty} left (threshold ${i.threshold})`);
  send("Low stock alert", "These products are running low:\n\n" + lines.join("\n"), (err) => {
    if (err && isConfigured()) console.error("[mailer] Low stock alert failed: " + err.message);
    if (callback) callback(err);
  });
}

module.exports = { isConfigured, sendTestEmail, sendLowStockAlert };
