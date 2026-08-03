# Security Audit — Task Manager

> Personal project audit, part of a security code review series covering my own full-stack MERN projects.

## Project Overview

- **Stack:** React (Vite) frontend + Express/Node backend + MongoDB (Mongoose)
- **Auth:** JWT signed manually with `jsonwebtoken`, passwords hashed with `bcryptjs`
- **Scope:** backend API — authentication flow, task CRUD routes, middleware
- **Methodology:** manual source code review (white-box) + targeted API testing with Thunder Client, mapped against OWASP Top 10 (2021)
- **Repo:** [github.com/auricodes/portfolio/tree/main/task-manager](https://github.com/auricodes/portfolio/tree/main/task-manager)

---

## Executive Summary

One critical finding: the `PUT /api/tasks/:id` route is missing both authentication and ownership checks, allowing any unauthenticated request to modify any task in the database. Two lower-severity findings relate to error handling and input validation. Authentication core logic (password hashing, JWT signing/expiry, ownership checks on the other CRUD routes) is implemented correctly.

| # | Finding | Severity | OWASP Category |
|---|---|---|---|
| 1 | Missing auth + ownership check on `PUT /api/tasks/:id` | Critical | A01:2021 – Broken Access Control |
| 2 | Raw error objects returned to client (register/login) | Low | A05:2021 – Security Misconfiguration |
| 3 | No password length/strength validation on register | Low | A07:2021 – Identification and Authentication Failures |

---

## Finding #1 — Missing auth + ownership check on `PUT /api/tasks/:id`

**Severity:** Critical
**File:** `taskmanager/server/routes/tasks.js`

### Description

Every other route in this file (`POST /`, `GET /`, `PATCH /:id`, `DELETE /:id`) is protected with `authMiddleware` and filters the query by `user: req.user`, correctly enforcing both authentication and resource ownership. The `PUT /:id` route — used to toggle a task's completed status — has neither:

```javascript
router.put("/:id", async (req, res) => {
  const updatedTask = await Task.findByIdAndUpdate(
    req.params.id,
    { completed: req.body.completed },
    { new: true }
  );
  res.json(updatedTask);
});
```

No `authMiddleware` in the route signature, and `findByIdAndUpdate` does not filter by owner.

### Proof of Concept

Request sent via Thunder Client, **no `Authorization` header included**:

```
PUT http://localhost:5000/api/tasks/<any_task_id>
Content-Type: application/json

{ "completed": true }
```

![PUT request with no Authorization header returns 200 OK](screenshots/finding1-put-no-auth-200ok.png)

Result: `200 OK`, task updated successfully — despite sending zero credentials and regardless of who owns the task.

### Impact

Any actor, authenticated or not, can toggle the completion status of any task belonging to any user, without knowing anything beyond a valid task ID (MongoDB ObjectIds, while not sequential, are exposed in the `GET /` response and therefore easy to harvest for a logged-in attacker).

### Fix

```javascript
router.put("/:id", authMiddleware, async (req, res) => {
  const updatedTask = await Task.findOneAndUpdate(
    { _id: req.params.id, user: req.user },
    { completed: req.body.completed },
    { new: true }
  );
  if (!updatedTask) return res.status(404).json({ message: "Task not found" });
  res.json(updatedTask);
});
```

Same request repeated after the fix, still with no `Authorization` header:

![PUT request with no Authorization header returns 401 Unauthorized after fix](screenshots/finding1-put-after-fix-401.png)

Result: `401 Unauthorized`, `{ "message": "Accesso negato" }` — confirmed fixed.

**Status:** [x] Fixed — commit: [`2df6e22`](https://github.com/auricodes/portfolio/commit/2df6e22761f07a1fecbea164576ebbda4470b16f)

---

## Finding #2 — Raw error objects returned to client

**Severity:** Low
**File:** `taskmanager/server/routes/auth.js` (`register` and `login`)

### Description

Both catch blocks in `auth.js` returned the raw error object directly to the client instead of a generic message:

```javascript
} catch (error) {
  res.status(500).json(error);
}
```

Note: the task routes (`tasks.js`) were already returning clean, generic error messages and did not need this fix.

### Proof of Concept

Request sent via Thunder Client to force a Mongoose `ValidationError`:

```
POST http://localhost:5000/api/auth/register
Content-Type: application/json

{
  "username": null,
  "email": "test-error@example.com",
  "password": "password123"
}
```

**Before the fix:** `500 Internal Server Error`, full Mongoose `ValidationError` object exposed — including internal field names, validator type, schema path, and the rejected value:

![Raw Mongoose ValidationError object exposed in API response](screenshots/finding2-poc-before-raw-error.png)

**After the fix**, same exact request: `500 Internal Server Error`, clean generic response:

![Clean generic error message after fix](screenshots/finding2-poc-after-clean-error.png)

The real error is still logged server-side via `console.error(error)` for debugging — it's just no longer exposed to the client.

### Impact

Returning raw error objects can leak internal implementation details (library names, schema structure, field names, stack traces in some configurations) to anyone who triggers a server error — useful reconnaissance for an attacker probing the app's internals.

### Fix

```javascript
} catch (error) {
  console.error(error); // server-side only
  res.status(500).json({ message: "Errore interno del server" });
}
```

Applied identically to both `register` and `login`.

**Status:** [x] Fixed — commit: [`f4b6e48`](https://github.com/auricodes/portfolio/commit/f4b6e48e52d8297a920a3cef3ca15cd360ea5233)

---

## Finding #3 — No password strength validation on register

**Severity:** Low
**File:** `taskmanager/server/routes/auth.js`

### Description

`POST /register` accepts any string as `password`, including empty or single-character values — there is no server-side length or complexity check.

### Impact

Users can create accounts with trivially weak passwords, making credential stuffing / brute-force attacks against `POST /login` more effective (this project also currently has no rate limiting on login, which compounds the risk — noted for a future iteration).

### Fix

```javascript
if (!password || password.length < 8) {
  return res.status(400).json({ message: "Password must be at least 8 characters" });
}
```

**Status:** [ ] Fixed — commit: `[link]`

---

## What was checked and found correct

- Passwords hashed with `bcryptjs`, salt rounds = 10 → adequate
- JWT signed with `process.env.JWT_SECRET` (not hardcoded), 1-day expiry (`expiresIn: "1d"`) → correct
- JWT payload contains only `userId`, no sensitive data → correct
- `POST /`, `GET /`, `PATCH /:id`, `DELETE /:id` all correctly enforce `authMiddleware` + ownership filtering (`user: req.user`) → correct
- `.env` is excluded via `.gitignore` and does not appear in the current repo tree → correct (git history not yet audited — see Next Steps)
- `username` and `email` enforced unique at schema level → correct

---

## Next Steps

- [ ] Run `git log -p -- .env` (or a tool like `gitleaks`) to confirm no secrets were committed before `.gitignore` was added
- [ ] Run `npm audit` in both `client/` and `server/` for known vulnerable dependencies
- [ ] Add rate limiting (`express-rate-limit`) to `POST /login`

---

## Lessons Learned

The `PUT /:id` route was almost certainly added later than the others, likely copy-pasted quickly to handle the "mark complete" toggle without going back to add the same protections already present on the sibling routes. It's a good example of why a fixed checklist (does every new route have `authMiddleware`? does every query filter by owner?) matters more than "remembering" — consistency has to be enforced by habit or by review, not by memory.