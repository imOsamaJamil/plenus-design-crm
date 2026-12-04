# Plenus Design CRM

React + TypeScript CRM frontend with a Node.js API and MySQL 8.4 database. A snapshot of the frontend before backend work is in `frontend-backup-2026-12-04/`.

## Local setup

Requirements: Node.js 20.19+ or 22.12+, and MySQL 8.4+ (or Docker Compose).

1. Copy `.env.example` to `.env`. Generate distinct random values for `DB_PASSWORD`, `DB_ROOT_PASSWORD`, `JWT_SECRET`, and `BOOTSTRAP_TOKEN`. Keep `.env` private.
2. Start MySQL. With Docker installed, use `docker compose up -d mysql`; otherwise configure local MySQL using `.env`.
3. Apply the schema with `npm run db:migrate`.
4. In one terminal run `npm run api`.
5. In another terminal run `npm run dev`. Open the local URL Vite prints (if 5173 and 5174 are busy, use the port Vite reports).
6. On first visit create the workspace owner using your name, email and a password of at least 12 characters. The server uses its private `BOOTSTRAP_TOKEN` setting internally; it is not entered in the browser. Once an owner exists, setup is disabled and sign-in is required.

API mode is enabled in `.env.example`. To run the frontend with sample/demo data instead, set `VITE_API_ENABLED=false` and restart Vite. Keep MySQL bound to loopback during local development. Production needs HTTPS, secure secret storage, backups, and deployment review.

## Database and API

The MySQL schema is in `database/schema.sql`. It defines users, per-user workspace state, clients, projects and notes, proposals and discounted line items, invoices and discounted line items, payments, tasks, schedule events, daily logs, change orders, vendors, purchase orders, files/folders, conversations/messages and audit entries.

The API includes authenticated CRUD routes for clients, projects, proposals, invoices and tasks; notes, folders, conversation/message, file, vendor, purchase-order, schedule, daily-log, change-order and payment routes; SMTP settings/test and invoice email-with-PDF routes; Stripe settings, Checkout links and webhook reconciliation; and owner/admin team user routes. Requests other than health and initial authentication use an HTTP-only session cookie.

## Current implementation and integrations

- API mode loads workspace records from MySQL and does not show the frontend's sample records.
- Clients, projects, proposals, invoices, tasks, project and workspace notes, folders, conversations and messages are connected to the relational API.
- Operations include schedule events, change orders, vendor and subcontractor records, purchase orders, direct job costs, and job-cost summaries. Linked non-draft purchase orders are included in project cost estimates.
- Invoice records include item discounts and deposits. Configured Stripe can create payment links, and configured SMTP can send invoice PDFs. Email and payment-link actions are opt-in in the invoice form.
- File metadata is stored in MySQL; uploaded file contents live in the local `storage/uploads/` directory, which is excluded from Git.

Before production use, configure real SMTP credentials, a Stripe secret key and webhook signing secret, HTTPS and a public application URL. The Stripe webhook secret is read from `STRIPE_WEBHOOK_SECRET`; SMTP and Stripe settings saved through the UI are held in API memory and must be re-entered after an API restart unless provided through server environment settings. Verify email, payment, backup/restore and deployment behavior in the target hosting environment.

Never commit `.env`, local database files, uploaded customer files, or production credentials. `.env.example` contains placeholders only.

## Useful commands

- `npm run db:migrate` — create/update schema
- `npm run api` — start API at `http://127.0.0.1:3001`
- `npm run dev` — start Vite development server
- `npm run build` — create production frontend assets

