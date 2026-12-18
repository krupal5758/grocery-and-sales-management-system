// Business-logic tests: sales, stock safety, returns, purchase orders,
// backup round-trip and P&L. Run with: npm test
process.env.DB_PATH = ":memory:";
process.env.JWT_SECRET = "test-secret";

const { test, before } = require("node:test");
const assert = require("node:assert/strict");
const request = require("supertest");
const app = require("../server");

before(() => new Promise((r) => setTimeout(r, 300)));

let admin = null;
let cashier = null;
const auth = (token) => ({ Authorization: "Bearer " + token });
const confirm = { "x-confirm": "yes" };

async function product(id) {
  const res = await request(app).get("/api/products").set(auth(admin));
  return res.body.find((p) => p.id === id);
}

test("setup: admin, cashier and sample data", async () => {
  await request(app).post("/api/auth/register")
    .send({ username: "owner", email: "o@t.com", password: "secret123", fullName: "Owner" });
  admin = (await request(app).post("/api/auth/login").send({ username: "owner", password: "secret123" })).body.token;

  const reg = await request(app).post("/api/auth/register").set(auth(admin))
    .send({ username: "cash", email: "c@t.com", password: "secret123", fullName: "Cash", role: "cashier" });
  assert.equal(reg.status, 201);
  cashier = (await request(app).post("/api/auth/login").send({ username: "cash", password: "secret123" })).body.token;

  const seed = await request(app).post("/api/seed").set(auth(admin)).set(confirm);
  assert.equal(seed.status, 200);
  // Seeding twice must still work (explicit ids keep the links valid).
  const seed2 = await request(app).post("/api/seed").set(auth(admin)).set(confirm);
  assert.equal(seed2.status, 200);
  assert.equal((await product(1)).name, "Basmati Rice");
});

test("sale reduces stock and computes discount + GST", async () => {
  const before = (await product(4)).stockQty; // Sugar @ 48
  const res = await request(app).post("/api/sales").set(auth(cashier))
    .send({ productId: 4, qty: 2, discount: 6, gstPercent: 5, customerId: 2 });
  assert.equal(res.status, 201);
  assert.equal(res.body.sale.grossTotal, 96);
  assert.equal(res.body.sale.taxableTotal, 90);
  assert.equal(res.body.sale.gstAmount, 4.5);
  assert.equal(res.body.sale.total, 94.5);
  assert.match(res.body.sale.invoiceNo, /^INV-\d{8}-\d{4}$/);
  assert.equal((await product(4)).stockQty, before - 2);
});

test("selling more than stock is rejected", async () => {
  const res = await request(app).post("/api/sales").set(auth(cashier)).send({ productId: 6, qty: 999 });
  assert.equal(res.status, 400);
  assert.equal(res.body.error, "Insufficient stock");
});

test("concurrent sales never oversell and never reuse an invoice number", async () => {
  const stock = (await product(6)).stockQty; // Tata Salt, seeded with 3
  const attempts = 10;
  const results = await Promise.all(
    Array.from({ length: attempts }, () =>
      request(app).post("/api/sales").set(auth(cashier)).send({ productId: 6, qty: 1 })
    )
  );
  const ok = results.filter((r) => r.status === 201);
  assert.equal(ok.length, stock);
  assert.ok(results.filter((r) => r.status !== 201).every((r) => r.status === 400));
  assert.equal((await product(6)).stockQty, 0);

  const all = await request(app).get("/api/sales").query({ pageSize: 100 }).set(auth(admin));
  const numbers = all.body.data.map((s) => s.invoiceNo);
  assert.equal(new Set(numbers).size, numbers.length);
});

test("cashier cannot change stock directly; manager-level users can", async () => {
  const denied = await request(app).put("/api/products/1/stock").set(auth(cashier)).send({ delta: 5 });
  assert.equal(denied.status, 403);

  const before = (await product(1)).stockQty;
  const okRes = await request(app).put("/api/products/1/stock").set(auth(admin)).send({ delta: 5 });
  assert.equal(okRes.status, 200);
  assert.equal(okRes.body.stockQty, before + 5);

  const neg = await request(app).put("/api/products/1/stock").set(auth(admin)).send({ delta: -100000 });
  assert.equal(neg.status, 400);
});

test("returns refund the price actually paid, pro-rata, and restore stock", async () => {
  // Seeded sale #1: 3 kg rice, ₹10 discount, 5% GST → total ₹367.50
  const stockBefore = (await product(1)).stockQty;

  const r1 = await request(app).post("/api/returns").set(auth(cashier)).send({ saleId: 1, qty: 1, reason: "Damaged" });
  assert.equal(r1.status, 201);
  assert.equal(r1.body.refundAmount, 122.5);

  const r2 = await request(app).post("/api/returns").set(auth(cashier)).send({ saleId: 1, qty: 2, reason: "Damaged" });
  assert.equal(r2.status, 201);
  assert.equal(r2.body.refundAmount, 245); // remainder: 367.5 - 122.5

  const over = await request(app).post("/api/returns").set(auth(cashier)).send({ saleId: 1, qty: 1, reason: "Again" });
  assert.equal(over.status, 400);

  assert.equal((await product(1)).stockQty, stockBefore + 3);
});

test("purchase order: receive adds stock once; cannot receive twice or cancel after", async () => {
  const create = await request(app).post("/api/purchase-orders").set(auth(admin))
    .send({ supplierId: 2, productId: 2, qty: 10, unitCost: 118 });
  assert.equal(create.status, 201);
  assert.match(create.body.poNumber, /^PO-\d{8}-\d{4}$/);

  const before = (await product(2)).stockQty;
  const rec = await request(app).put(`/api/purchase-orders/${create.body.id}/receive`).set(auth(admin));
  assert.equal(rec.status, 200);
  assert.equal((await product(2)).stockQty, before + 10);
  assert.equal((await product(2)).costPrice, 118);

  const again = await request(app).put(`/api/purchase-orders/${create.body.id}/receive`).set(auth(admin));
  assert.equal(again.status, 400);
  const cancel = await request(app).put(`/api/purchase-orders/${create.body.id}/cancel`).set(auth(admin));
  assert.equal(cancel.status, 400);

  const cashierPo = await request(app).post("/api/purchase-orders").set(auth(cashier))
    .send({ supplierId: 2, productId: 2, qty: 1, unitCost: 1 });
  assert.equal(cashierPo.status, 403);
});

test("profit & loss subtracts refunds", async () => {
  const pl = (await request(app).get("/api/reports/profit-loss").set(auth(admin))).body;
  assert.ok(pl.refunds >= 367.5);
  assert.equal(pl.revenue, Math.round((pl.grossSales - pl.refunds) * 100) / 100);
  assert.equal(pl.netProfit, Math.round((pl.grossProfit - pl.expenses) * 100) / 100);
});

test("export → clear → import restores every table exactly", async () => {
  const exp1 = (await request(app).get("/api/export").set(auth(admin))).body;
  const pl1 = (await request(app).get("/api/reports/profit-loss").set(auth(admin))).body;
  for (const key of ["products", "sales", "customers", "suppliers", "expenses", "purchaseOrders", "returns"]) {
    assert.ok(exp1[key].length > 0, `export has ${key}`);
  }

  const clear = await request(app).delete("/api/clear").set(auth(admin)).set(confirm);
  assert.equal(clear.status, 200);
  assert.equal((await request(app).get("/api/products").set(auth(admin))).body.length, 0);

  const imp = await request(app).post("/api/import").set(auth(admin)).set(confirm).send(exp1);
  assert.equal(imp.status, 200);
  assert.equal(imp.body.counts.skipped, 0);

  const exp2 = (await request(app).get("/api/export").set(auth(admin))).body;
  const strip = ({ exportedAt, ...rest }) => rest;
  assert.deepEqual(strip(exp2), strip(exp1));

  const pl2 = (await request(app).get("/api/reports/profit-loss").set(auth(admin))).body;
  assert.deepEqual(pl2, pl1);

  // Sales keep working after import (no invoice-number clash with imported rows).
  const sale = await request(app).post("/api/sales").set(auth(cashier)).send({ productId: 4, qty: 1 });
  assert.equal(sale.status, 201);
});

test("a bad import changes nothing", async () => {
  const before = (await request(app).get("/api/export").set(auth(admin))).body;

  const empty = await request(app).post("/api/import").set(auth(admin)).set(confirm).send({ foo: 1 });
  assert.equal(empty.status, 400);

  // Duplicate product names violate a UNIQUE constraint mid-import → whole import rolls back.
  const broken = await request(app).post("/api/import").set(auth(admin)).set(confirm)
    .send({ products: [{ name: "Dup", category: "X", unit: "kg", unitPrice: 1, stockQty: 1 },
                       { name: "Dup", category: "X", unit: "kg", unitPrice: 1, stockQty: 1 }] });
  assert.equal(broken.status, 400);

  const after = (await request(app).get("/api/export").set(auth(admin))).body;
  const strip = ({ exportedAt, ...rest }) => rest;
  assert.deepEqual(strip(after), strip(before));
});

test("import requires admin and the confirm header", async () => {
  const noHeader = await request(app).post("/api/import").set(auth(admin)).send({ products: [] });
  assert.equal(noHeader.status, 400);
  const cashierImport = await request(app).post("/api/import").set(auth(cashier)).set(confirm).send({ products: [] });
  assert.equal(cashierImport.status, 403);
});
