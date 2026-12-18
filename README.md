# Grocery & Sales Management System

A point-of-sale and inventory system for a small grocery (kirana) store: billing with GST, stock tracking, customers, suppliers, purchase orders, returns, expenses and profit & loss reports, with separate logins for the owner, managers and cashiers.

Built with **Node.js + Express**, **SQLite** and an **AngularJS** frontend. There's no build step, so it runs with `npm install` and `npm start`.

## Quick start

Requires **Node.js 18 or newer**.

```bash
npm install
cp .env.example .env      # then set JWT_SECRET (see below)
npm start
```

Open **http://localhost:3000**:

1. On first launch the login screen asks you to **create the owner account**. This account is the **admin**.
2. Go to **Settings → Load Sample Data** to fill the store with demo products, customers, sales, a purchase order and expenses.
3. Try a sale from **Sales**, then look at **Dashboard** and **Reports**.

For a JWT secret, run this and paste the output into `.env`:

```bash
node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"
```

If `JWT_SECRET` is not set, the app still runs, but everyone is logged out whenever the server restarts.

## Features

| Area | What you can do |
|---|---|
| **Billing** | Pick a product, apply discount and GST, choose Cash / UPI / Card, link a customer. Every sale gets a unique invoice number (`INV-YYYYMMDD-0001`). |
| **Inventory** | Add / edit products with cost and selling price, supplier, and an auto-generated EAN-13 barcode (lookup via `/api/products/barcode/:code`). Low-stock alerts at a threshold you set. |
| **Returns** | Return part or all of a sale. Refund = what the customer actually paid (after discount, including GST), and stock goes back on the shelf. |
| **Customers** | Customer list with phone search, purchase history, total spend, visit count, top customers. |
| **Suppliers & purchase orders** | Raise a PO, then mark it received: stock and cost price update automatically. |
| **Expenses** | Rent, electricity, salaries, etc., by category. |
| **Reports** | Daily revenue chart, top products, monthly revenue, profit & loss (revenue − refunds − cost of goods − expenses). |
| **Admin** | Staff accounts, store settings, audit log of every action, JSON export / import, server-side backups (last 7 kept), optional low-stock emails. |
| **UI** | Dark mode, responsive layout. |

## Roles

| | Admin | Manager | Cashier |
|---|:-:|:-:|:-:|
| Make sales, process returns, add customers | ✅ | ✅ | ✅ |
| Products, stock, suppliers, purchase orders, expenses | ✅ | ✅ | view only |
| Audit log | ✅ | ✅ | — |
| Staff accounts, settings, export / import / backup, delete expenses | ✅ | — | — |

Admins create manager and cashier accounts from the **Users** page. Public sign-up is closed after the first account.

## Data & backups

- Data lives in a single SQLite file, `data.db`, created on first run (not committed to git).
- **Export** downloads everything (products, sales, customers, suppliers, purchase orders, returns, expenses, settings) as JSON. **Import** of that file restores it exactly. Import runs as one transaction, so a bad file changes nothing.
- **Export / Import** are under **Settings**. You can choose the exported `.json` file directly. **Backup** (a separate page) saves the same JSON on the server in `backups/` and keeps the last 7.

## Email alerts (optional)

Fill in the `SMTP_*` and `ALERT_EMAIL` values in `.env` to get an email when a sale drops a product to the low-stock threshold. Use **Settings → Send test email** to check. Leave them empty to turn email off.

## Tests

```bash
npm test
```

The tests run against an in-memory database (your `data.db` is never touched) and cover:

- login and roles
- billing maths
- concurrent sales: no overselling and no duplicate invoice numbers
- returns and refunds
- purchase orders
- profit & loss
- a full export → clear → import round-trip

## Deploying

`railway.toml` is included for [Railway](https://railway.app). Set `JWT_SECRET` and `NODE_ENV=production` in the service variables. SQLite needs a persistent volume mounted where `data.db` lives, otherwise data resets on every deploy. `/api/health` is the health check.

## Project structure

```
├── server.js          API routes
├── db.js              Database connection, schema and migrations
├── dbtx.js            Promise helpers + transaction lock (stock & invoice safety)
├── auth.js            Password hashing, JWT, role middleware
├── validate.js        Input validation helpers
├── mailer.js          Optional SMTP email alerts
├── public/
│   ├── index.html     UI
│   ├── app.js         AngularJS controller
│   └── styles.css     Styles
├── test/              node:test + supertest suites
└── .env.example       Environment variable reference
```

## Notes

- Prices are in INR (₹).
- Each sale is for one product line. Ring up several items as separate sales.
- Profit & loss uses each product's current cost price.

## License

MIT
