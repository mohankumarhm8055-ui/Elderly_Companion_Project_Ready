import type { Config, Context } from "@netlify/functions";
import { getDatabase } from "@netlify/database";
import { createHmac, randomBytes, scryptSync, timingSafeEqual } from "node:crypto";

interface UserRow {
  id: number;
  name: string;
  email: string;
  password_hash: string;
  role: "elderly" | "caregiver";
}

interface CheckInRow {
  id: number;
  user_id: number;
  feeling: string | null;
  sleep: string | null;
  medicine: string | null;
  meals: string | null;
  assistance: string | null;
  created_at: string | Date;
}

interface AlertRow {
  id: number;
  user_id: number;
  elderly_name?: string;
  message: string;
  created_at: string | Date;
  acknowledged: boolean;
}

interface MedicationRow {
  id: number;
  user_id: number;
  medicine_name: string;
  reminder_time: string | null;
  instructions: string | null;
  completed: boolean;
}

interface NotificationRow {
  id: number;
  user_id: number;
  message: string;
  created_at: string | Date;
  is_read: boolean;
}

const SESSION_COOKIE = "ec_session";
const FLASH_COOKIE = "ec_flash";
const db = getDatabase();

function getSecret(): string {
  const secret = Netlify.env.get("SECRET_KEY");
  if (!secret) {
    throw new Error("SECRET_KEY environment variable is required.");
  }
  return secret;
}

function escapeHtml(value: unknown): string {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function formatDate(value: string | Date): string {
  const d = value instanceof Date ? value : new Date(value);
  if (Number.isNaN(d.getTime())) return String(value ?? "");
  return d.toLocaleString("en-GB", {
    day: "2-digit",
    month: "short",
    year: "numeric",
    hour: "2-digit",
    minute: "2-digit",
    hour12: true,
    timeZone: "UTC",
  });
}

function hashPassword(password: string): string {
  const salt = randomBytes(16).toString("hex");
  const derived = scryptSync(password, salt, 64).toString("hex");
  return `${salt}:${derived}`;
}

function verifyPassword(password: string, stored: string): boolean {
  const parts = stored.split(":");
  if (parts.length !== 2) return false;
  const [salt, expectedHex] = parts;
  const actualBuf = scryptSync(password, salt, 64);
  const expectedBuf = Buffer.from(expectedHex, "hex");
  if (actualBuf.length !== expectedBuf.length) return false;
  return timingSafeEqual(actualBuf, expectedBuf);
}

function signPayload(payload: object): string {
  const json = Buffer.from(JSON.stringify(payload), "utf8").toString("base64url");
  const sig = createHmac("sha256", getSecret()).update(json).digest("base64url");
  return `${json}.${sig}`;
}

function verifySignedPayload<T>(token: string | undefined): T | null {
  if (!token) return null;
  const dot = token.indexOf(".");
  if (dot <= 0) return null;
  const json = token.slice(0, dot);
  const sig = token.slice(dot + 1);
  const expectedSig = createHmac("sha256", getSecret()).update(json).digest("base64url");
  const a = Buffer.from(sig);
  const b = Buffer.from(expectedSig);
  if (a.length !== b.length || !timingSafeEqual(a, b)) return null;
  try {
    return JSON.parse(Buffer.from(json, "base64url").toString("utf8")) as T;
  } catch {
    return null;
  }
}

function parseCookies(req: Request): Record<string, string> {
  const raw = req.headers.get("cookie") || "";
  const out: Record<string, string> = {};
  for (const part of raw.split(";")) {
    const eq = part.indexOf("=");
    if (eq > 0) {
      const k = part.slice(0, eq).trim();
      const v = part.slice(eq + 1).trim();
      out[k] = decodeURIComponent(v);
    }
  }
  return out;
}

function makeCookieHeader(name: string, value: string, maxAgeSeconds: number): string {
  return `${name}=${encodeURIComponent(value)}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${maxAgeSeconds}`;
}

function redirectResponse(location: string, cookies: string[] = []): Response {
  const headers = new Headers({ Location: location });
  for (const c of cookies) {
    headers.append("Set-Cookie", c);
  }
  return new Response(null, { status: 302, headers });
}

function htmlResponse(html: string, status = 200, cookies: string[] = []): Response {
  const headers = new Headers({ "Content-Type": "text/html; charset=utf-8" });
  for (const c of cookies) {
    headers.append("Set-Cookie", c);
  }
  return new Response(html, { status, headers });
}

function renderLayout(
  title: string,
  content: string,
  user: UserRow | null,
  flashes: string[] = []
): string {
  const nav = user
    ? `<nav><span>${escapeHtml(user.name)}</span><a href="/dashboard">Dashboard</a><a href="/logout">Logout</a></nav>`
    : `<nav><a href="/login">Login</a><a href="/register">Register</a></nav>`;

  const messagesHtml =
    flashes.length > 0
      ? `<div class="messages">${flashes.map((m) => `<p>${escapeHtml(m)}</p>`).join("")}</div>`
      : "";

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>${escapeHtml(title)}</title>
  <link rel="stylesheet" href="/static/style.css">
</head>
<body>
<header class="topbar">
  <a class="brand" href="/">Elderly Companion</a>
  ${nav}
</header>
<main class="container">
  ${messagesHtml}
  ${content}
</main>
<footer>Supporting everyday wellbeing and caregiver connection.</footer>
</body>
</html>`;
}

function renderLogin(user: UserRow | null, flashes: string[]): string {
  return renderLayout(
    "Login",
    `<section class="panel narrow"><h1>Welcome back</h1><p>Sign in to your account.</p>
<form method="post" action="/login">
<label>Email</label><input type="email" name="email" required>
<label>Password</label><input type="password" name="password" required>
<button type="submit">Login</button>
</form><p>New here? <a href="/register">Create an account</a></p></section>`,
    user,
    flashes
  );
}

function renderRegister(user: UserRow | null, flashes: string[]): string {
  return renderLayout(
    "Register",
    `<section class="panel narrow"><h1>Create an account</h1>
<form method="post" action="/register">
<label>Full name</label><input name="name" required>
<label>Email</label><input type="email" name="email" required>
<label>Password (minimum 6 characters)</label><input type="password" name="password" minlength="6" required>
<label>Account type</label><select name="role" required><option value="">Choose account type</option><option value="elderly">Elderly</option><option value="caregiver">Caregiver</option></select>
<button type="submit">Register</button>
</form><p>Already registered? <a href="/login">Login</a></p></section>`,
    user,
    flashes
  );
}

async function getCurrentUser(cookies: Record<string, string>): Promise<UserRow | null> {
  const session = verifySignedPayload<{ uid: number; exp: number }>(cookies[SESSION_COOKIE]);
  if (!session || session.exp < Date.now()) return null;
  const rows = await db.sql<UserRow>`SELECT id, name, email, password_hash, role FROM users WHERE id = ${session.uid} LIMIT 1`;
  return rows[0] ?? null;
}

function readFlashes(cookies: Record<string, string>): { flashes: string[]; clearHeader: string[] } {
  const data = verifySignedPayload<{ messages: string[] }>(cookies[FLASH_COOKIE]);
  if (!data || !Array.isArray(data.messages) || data.messages.length === 0) {
    return { flashes: [], clearHeader: [] };
  }
  return {
    flashes: data.messages,
    clearHeader: [makeCookieHeader(FLASH_COOKIE, "", 0)],
  };
}

function setFlashCookie(message: string): string {
  return makeCookieHeader(FLASH_COOKIE, signPayload({ messages: [message] }), 60);
}

function setSessionCookie(userId: number): string {
  const exp = Date.now() + 7 * 24 * 60 * 60 * 1000;
  return makeCookieHeader(SESSION_COOKIE, signPayload({ uid: userId, exp }), 7 * 24 * 60 * 60);
}

export default async (req: Request, _context: Context) => {
  const url = new URL(req.url);
  const path = url.pathname.length > 1 ? url.pathname.replace(/\/+$/, "") : url.pathname;
  const method = req.method.toUpperCase();
  const cookies = parseCookies(req);
  const user = await getCurrentUser(cookies);
  const { flashes, clearHeader } = readFlashes(cookies);

  try {
    if (path === "/favicon.ico") {
      return new Response(null, { status: 204 });
    }

    if (path === "/" && method === "GET") {
      return redirectResponse(user ? "/dashboard" : "/login");
    }

    if (path === "/register") {
      if (method === "GET") {
        return htmlResponse(renderRegister(user, flashes), 200, clearHeader);
      }
      if (method === "POST") {
        const form = await req.formData();
        const name = String(form.get("name") ?? "").trim();
        const email = String(form.get("email") ?? "").trim().toLowerCase();
        const password = String(form.get("password") ?? "");
        const role = String(form.get("role") ?? "");

        if (!name || !email || password.length < 6 || (role !== "elderly" && role !== "caregiver")) {
          return htmlResponse(
            renderRegister(user, ["Enter all details. Password must be at least 6 characters."]),
            200,
            clearHeader
          );
        }

        const existing = await db.sql<{ id: number }>`SELECT id FROM users WHERE email = ${email} LIMIT 1`;
        if (existing.length > 0) {
          return htmlResponse(
            renderRegister(user, ["An account with this email already exists."]),
            200,
            clearHeader
          );
        }

        const passwordHash = hashPassword(password);
        const inserted = await db.sql<UserRow>`
          INSERT INTO users (name, email, password_hash, role)
          VALUES (${name}, ${email}, ${passwordHash}, ${role})
          RETURNING id, name, email, password_hash, role
        `;
        const created = inserted[0];
        return redirectResponse("/dashboard", [
          setSessionCookie(created.id),
          setFlashCookie("Account created successfully."),
        ]);
      }
    }

    if (path === "/login") {
      if (method === "GET") {
        return htmlResponse(renderLogin(user, flashes), 200, clearHeader);
      }
      if (method === "POST") {
        const form = await req.formData();
        const email = String(form.get("email") ?? "").trim().toLowerCase();
        const password = String(form.get("password") ?? "");
        const rows = await db.sql<UserRow>`
          SELECT id, name, email, password_hash, role FROM users WHERE email = ${email} LIMIT 1
        `;
        const found = rows[0];
        if (found && verifyPassword(password, found.password_hash)) {
          return redirectResponse("/dashboard", [setSessionCookie(found.id), ...clearHeader]);
        }
        return htmlResponse(renderLogin(user, ["Invalid email or password."]), 200, clearHeader);
      }
    }

    if (path === "/logout" && method === "GET") {
      return redirectResponse("/login", [
        makeCookieHeader(SESSION_COOKIE, "", 0),
        setFlashCookie("You have been logged out."),
      ]);
    }

    const isProtectedRoute = /^\/(dashboard|checkin|sos|link_elderly|elderly_updates\/\d+|medications|complete_medicine\/\d+|notifications|mark_notification_read\/\d+)$/.test(path);
    if (!isProtectedRoute) {
      return new Response("Not Found", { status: 404 });
    }

    if (!user) {
      return redirectResponse("/login", [setFlashCookie("Please log in to continue.")]);
    }

    if (path === "/dashboard" && method === "GET") {
      if (user.role === "elderly") {
        const content = `<h1>Hello, ${escapeHtml(user.name)}!</h1><p class="lead">How are you feeling today?</p>
<div class="cards">
<a class="card" href="/checkin"><h2>Daily check-in</h2><p>Share how you are feeling, sleeping and eating.</p></a>
<a class="card" href="/medications"><h2>My medications</h2><p>View and manage your medicine reminders.</p></a>
</div>
<section class="panel sos"><h2>Need urgent help?</h2><p>Send an alert to your linked caregiver.</p>
<form method="post" action="/sos"><input name="message" placeholder="Optional message"><button class="danger" type="submit">Send SOS Alert</button></form></section>`;
        return htmlResponse(renderLayout("Elderly Dashboard", content, user, flashes), 200, clearHeader);
      }

      if (user.role === "caregiver") {
        const members = await db.sql<UserRow>`
          SELECT u.id, u.name, u.email, u.role
          FROM caregiver_links cl
          JOIN users u ON u.id = cl.elderly_id
          WHERE cl.caregiver_id = ${user.id}
          ORDER BY u.name ASC
        `;
        const alerts = await db.sql<AlertRow>`
          SELECT ea.id, ea.user_id, u.name AS elderly_name, ea.message, ea.created_at, ea.acknowledged
          FROM emergency_alerts ea
          JOIN caregiver_links cl ON cl.elderly_id = ea.user_id
          JOIN users u ON u.id = ea.user_id
          WHERE cl.caregiver_id = ${user.id} AND ea.acknowledged = FALSE
          ORDER BY ea.created_at DESC
        `;

        const membersHtml =
          members.length > 0
            ? `<div class="cards">${members
                .map(
                  (m) =>
                    `<a class="card" href="/elderly_updates/${m.id}"><h3>${escapeHtml(m.name)}</h3><p>${escapeHtml(m.email)}</p><strong>View wellness updates →</strong></a>`
                )
                .join("")}</div>`
            : `<section class="panel"><p>No elderly accounts linked yet. Use “Link an elderly account” to get started.</p></section>`;

        const alertsHtml =
          alerts.length > 0
            ? `<h2>Unacknowledged SOS alerts</h2>${alerts
                .map(
                  (a) =>
                    `<section class="panel alert"><strong>${escapeHtml(a.message)}</strong><p>From ${escapeHtml(a.elderly_name || `user ID ${a.user_id}`)} · ${escapeHtml(formatDate(a.created_at))}</p></section>`
                )
                .join("")}`
            : "";

        const content = `<h1>Caregiver Dashboard</h1><p class="lead">Welcome, ${escapeHtml(user.name)}.</p>
<a class="button-link" href="/link_elderly">Link an elderly account</a>
<a class="button-link secondary" href="/notifications">Notifications</a>
<h2>Linked elderly accounts</h2>
${membersHtml}
${alertsHtml}`;
        return htmlResponse(renderLayout("Caregiver Dashboard", content, user, flashes), 200, clearHeader);
      }

      return new Response("Forbidden", { status: 403 });
    }

    if (path === "/checkin") {
      if (user.role !== "elderly") return new Response("Forbidden", { status: 403 });
      if (method === "GET") {
        const content = `<section class="panel"><h1>Daily Wellness Check-in</h1>
<form method="post" action="/checkin">
<label>How are you feeling today?</label><select name="feeling" required><option>Good</option><option>Okay</option><option>Not well</option><option>Sad</option><option>Anxious</option></select>
<label>How did you sleep?</label><select name="sleep"><option>Well</option><option>Average</option><option>Poorly</option></select>
<label>Did you take your medicine?</label><select name="medicine"><option>Yes</option><option>No</option><option>Not prescribed today</option></select>
<label>Have you had your meals?</label><select name="meals"><option>All meals</option><option>Some meals</option><option>No meals yet</option></select>
<label>Do you need any assistance?</label><textarea name="assistance" rows="3" placeholder="Tell your caregiver if you need anything"></textarea>
<button type="submit">Submit check-in</button></form></section>`;
        return htmlResponse(renderLayout("Wellness Check-in", content, user, flashes), 200, clearHeader);
      }
      if (method === "POST") {
        const form = await req.formData();
        const feeling = String(form.get("feeling") ?? "").trim();
        const sleep = String(form.get("sleep") ?? "").trim();
        const medicine = String(form.get("medicine") ?? "").trim();
        const meals = String(form.get("meals") ?? "").trim();
        const assistance = String(form.get("assistance") ?? "").trim();

        await db.sql`
          INSERT INTO check_ins (user_id, feeling, sleep, medicine, meals, assistance)
          VALUES (${user.id}, ${feeling}, ${sleep}, ${medicine}, ${meals}, ${assistance})
        `;
        const links = await db.sql<{ caregiver_id: number }>`
          SELECT caregiver_id FROM caregiver_links WHERE elderly_id = ${user.id}
        `;
        for (const link of links) {
          await db.sql`
            INSERT INTO notifications (user_id, message)
            VALUES (${link.caregiver_id}, ${`${user.name} submitted a wellness check-in.`})
          `;
        }
        return redirectResponse("/dashboard", [setFlashCookie("Your wellness check-in has been submitted.")]);
      }
    }

    if (path === "/sos" && method === "POST") {
      if (user.role !== "elderly") return new Response("Forbidden", { status: 403 });
      const form = await req.formData();
      const message = String(form.get("message") ?? "").trim() || "Emergency assistance requested";
      await db.sql`
        INSERT INTO emergency_alerts (user_id, message) VALUES (${user.id}, ${message})
      `;
      const links = await db.sql<{ caregiver_id: number }>`
        SELECT caregiver_id FROM caregiver_links WHERE elderly_id = ${user.id}
      `;
      for (const link of links) {
        await db.sql`
          INSERT INTO notifications (user_id, message)
          VALUES (${link.caregiver_id}, ${`EMERGENCY from ${user.name}: ${message}`})
        `;
      }
      return redirectResponse("/dashboard", [setFlashCookie("Emergency alert sent to your linked caregiver(s).")]);
    }

    if (path === "/link_elderly") {
      if (user.role !== "caregiver") return new Response("Forbidden", { status: 403 });
      if (method === "GET") {
        const content = `<section class="panel narrow"><h1>Link Elderly Account</h1><p>Enter the email address used by the elderly person's account.</p>
<form method="post" action="/link_elderly"><label>Elderly account email</label><input type="email" name="email" required><button type="submit">Link account</button></form>
<a href="/dashboard">Back to dashboard</a></section>`;
        return htmlResponse(renderLayout("Link Elderly Account", content, user, flashes), 200, clearHeader);
      }
      if (method === "POST") {
        const form = await req.formData();
        const email = String(form.get("email") ?? "").trim().toLowerCase();
        const elderlyRows = await db.sql<UserRow>`
          SELECT id, name, email, role FROM users WHERE email = ${email} AND role = 'elderly' LIMIT 1
        `;
        const elderly = elderlyRows[0];
        if (!elderly) {
          return redirectResponse("/link_elderly", [setFlashCookie("Elderly account not found.")]);
        }
        const existing = await db.sql<{ id: number }>`
          SELECT id FROM caregiver_links WHERE caregiver_id = ${user.id} AND elderly_id = ${elderly.id} LIMIT 1
        `;
        if (existing.length > 0) {
          return redirectResponse("/dashboard", [setFlashCookie("Account already linked!")]);
        }
        await db.sql`
          INSERT INTO caregiver_links (caregiver_id, elderly_id) VALUES (${user.id}, ${elderly.id})
        `;
        await db.sql`
          INSERT INTO notifications (user_id, message) VALUES (${user.id}, ${`You linked ${elderly.name}'s account.`})
        `;
        return redirectResponse("/dashboard", [setFlashCookie("Elderly account linked successfully!")]);
      }
    }

    const updatesMatch = path.match(/^\/elderly_updates\/(\d+)$/);
    if (updatesMatch && method === "GET") {
      if (user.role !== "caregiver") return new Response("Forbidden", { status: 403 });
      const elderlyId = Number(updatesMatch[1]);
      const links = await db.sql<{ id: number }>`
        SELECT id FROM caregiver_links WHERE caregiver_id = ${user.id} AND elderly_id = ${elderlyId} LIMIT 1
      `;
      if (links.length === 0) return new Response("Forbidden", { status: 403 });
      const elderlyRows = await db.sql<UserRow>`
        SELECT id, name, email, role FROM users WHERE id = ${elderlyId} LIMIT 1
      `;
      const elderly = elderlyRows[0];
      if (!elderly) return new Response("Not Found", { status: 404 });

      const records = await db.sql<CheckInRow>`
        SELECT id, user_id, feeling, sleep, medicine, meals, assistance, created_at
        FROM check_ins WHERE user_id = ${elderlyId} ORDER BY created_at DESC
      `;
      const recordsHtml =
        records.length > 0
          ? records
              .map(
                (item) => `<section class="panel"><div class="date">${escapeHtml(formatDate(item.created_at))}</div>
<p><strong>Feeling:</strong> ${escapeHtml(item.feeling || "—")}</p><p><strong>Sleep:</strong> ${escapeHtml(item.sleep || "—")}</p><p><strong>Medicine:</strong> ${escapeHtml(item.medicine || "—")}</p><p><strong>Meals:</strong> ${escapeHtml(item.meals || "—")}</p><p><strong>Assistance:</strong> ${escapeHtml(item.assistance || "None")}</p></section>`
              )
              .join("")
          : `<section class="panel">No wellness check-ins submitted yet.</section>`;

      const content = `<h1>Wellness updates: ${escapeHtml(elderly.name)}</h1><p>${escapeHtml(elderly.email)}</p>${recordsHtml}`;
      return htmlResponse(renderLayout("Wellness Updates", content, user, flashes), 200, clearHeader);
    }

    if (path === "/medications") {
      if (user.role !== "elderly") return new Response("Forbidden", { status: 403 });
      if (method === "POST") {
        const form = await req.formData();
        const medicineName = String(form.get("medicine_name") ?? "").trim();
        if (!medicineName) {
          return redirectResponse("/medications", [setFlashCookie("Please enter a medicine name.")]);
        }
        const reminderTime = String(form.get("reminder_time") ?? "").trim();
        const instructions = String(form.get("instructions") ?? "").trim();
        await db.sql`
          INSERT INTO medications (user_id, medicine_name, reminder_time, instructions)
          VALUES (${user.id}, ${medicineName}, ${reminderTime}, ${instructions})
        `;
        return redirectResponse("/medications", [setFlashCookie("Medication added.")]);
      }
      if (method === "GET") {
        const medicines = await db.sql<MedicationRow>`
          SELECT id, user_id, medicine_name, reminder_time, instructions, completed
          FROM medications WHERE user_id = ${user.id} ORDER BY id DESC
        `;
        const medsHtml =
          medicines.length > 0
            ? medicines
                .map(
                  (item) => `<section class="panel"><h3>${escapeHtml(item.medicine_name)}</h3><p>Reminder: ${escapeHtml(item.reminder_time || "Not set")}</p><p>${escapeHtml(item.instructions || "")}</p>
${
  item.completed
    ? `<span class="status">Marked as taken</span>`
    : `<form method="post" action="/complete_medicine/${item.id}"><button type="submit">Mark as taken</button></form>`
}</section>`
                )
                .join("")
            : `<p>No medications added yet.</p>`;

        const content = `<h1>Medication Management</h1>
<section class="panel"><h2>Add medication</h2><form method="post" action="/medications">
<label>Medicine name</label><input name="medicine_name" required>
<label>Reminder time</label><input name="reminder_time" placeholder="e.g. 8:00 AM">
<label>Instructions</label><textarea name="instructions" rows="2"></textarea>
<button type="submit">Add medication</button></form></section>
<h2>Your medicines</h2>
${medsHtml}`;
        return htmlResponse(renderLayout("Medications", content, user, flashes), 200, clearHeader);
      }
    }

    const completeMedMatch = path.match(/^\/complete_medicine\/(\d+)$/);
    if (completeMedMatch && method === "POST") {
      if (user.role !== "elderly") return new Response("Forbidden", { status: 403 });
      const medId = Number(completeMedMatch[1]);
      const rows = await db.sql<MedicationRow>`
        SELECT id, user_id FROM medications WHERE id = ${medId} LIMIT 1
      `;
      if (rows.length === 0 || rows[0].user_id !== user.id) {
        return new Response("Not Found", { status: 404 });
      }
      await db.sql`UPDATE medications SET completed = TRUE WHERE id = ${medId}`;
      return redirectResponse("/medications", [setFlashCookie("Medication marked as taken.")]);
    }

    if (path === "/notifications" && method === "GET") {
      if (user.role !== "caregiver") return new Response("Forbidden", { status: 403 });
      const items = await db.sql<NotificationRow>`
        SELECT id, user_id, message, created_at, is_read
        FROM notifications WHERE user_id = ${user.id} ORDER BY created_at DESC
      `;
      const itemsHtml =
        items.length > 0
          ? items
              .map(
                (item) => `<section class="panel"><p>${escapeHtml(item.message)}</p><small>${escapeHtml(formatDate(item.created_at))}</small>
${
  item.is_read
    ? `<span class="status">Read</span>`
    : `<form method="post" action="/mark_notification_read/${item.id}"><button class="secondary" type="submit">Mark as read</button></form>`
}</section>`
              )
              .join("")
          : `<section class="panel">No notifications yet.</section>`;
      return htmlResponse(renderLayout("Notifications", `<h1>Notifications</h1>${itemsHtml}`, user, flashes), 200, clearHeader);
    }

    const readNotifMatch = path.match(/^\/mark_notification_read\/(\d+)$/);
    if (readNotifMatch && method === "POST") {
      if (user.role !== "caregiver") return new Response("Forbidden", { status: 403 });
      const notifId = Number(readNotifMatch[1]);
      const rows = await db.sql<NotificationRow>`
        SELECT id, user_id FROM notifications WHERE id = ${notifId} LIMIT 1
      `;
      if (rows.length === 0 || rows[0].user_id !== user.id) {
        return new Response("Not Found", { status: 404 });
      }
      await db.sql`UPDATE notifications SET is_read = TRUE WHERE id = ${notifId}`;
      return redirectResponse("/notifications");
    }

    return new Response("Not Found", { status: 404 });
  } catch (err) {
    console.error("App error:", err);
    return htmlResponse(
      renderLayout("Error", `<section class="panel"><h1>Something went wrong</h1><p>Please try again in a moment.</p></section>`, user),
      500
    );
  }
};

export const config: Config = {
  path: ["/", "/*"],
  excludedPath: ["/static/*"],
  preferStatic: true,
};
