-- name: CreateOrg :execlastid
INSERT INTO orgs (slug, name) VALUES (?, ?);

-- name: GetOrg :one
SELECT * FROM orgs WHERE id = ?;

-- name: RenameOrg :exec
UPDATE orgs SET name = ? WHERE id = ?;

-- name: SaveReport :exec
INSERT INTO reports (org_id, created_at, body) VALUES (?, ?, ?)
ON DUPLICATE KEY UPDATE created_at = VALUES(created_at), body = VALUES(body);

-- name: GetReport :one
SELECT * FROM reports WHERE org_id = ?;

-- name: GetOrgBySlug :one
SELECT * FROM orgs WHERE slug = ?;

-- name: CreateUser :execlastid
INSERT INTO users (email, name, password_hash, platform_admin) VALUES (?, ?, ?, ?);

-- name: GetUser :one
SELECT * FROM users WHERE id = ?;

-- name: GetUserByEmail :one
SELECT * FROM users WHERE email = ?;

-- name: GetUserByOIDC :one
SELECT * FROM users WHERE oidc_subject = ?;

-- name: LinkOIDC :exec
UPDATE users SET oidc_subject = ? WHERE id = ?;

-- name: SetPassword :exec
UPDATE users SET password_hash = ? WHERE id = ?;

-- name: ListUsers :many
SELECT id, email, name, platform_admin FROM users ORDER BY id;

-- name: SetBio :exec
UPDATE users SET bio = ? WHERE id = ?;

-- name: ListOrgSpeakers :many
SELECT users.name, users.bio FROM users JOIN memberships ON memberships.user_id = users.id
WHERE memberships.org_id = ? AND memberships.role = 'speaker'
ORDER BY users.name;

-- name: UpdateUser :exec
UPDATE users SET name = ?, email = ?, platform_admin = ? WHERE id = ?;

-- name: SetMemberRole :exec
INSERT INTO memberships (org_id, user_id, role) VALUES (?, ?, ?)
ON DUPLICATE KEY UPDATE role = VALUES(role);

-- name: ListOrgMembers :many
SELECT users.id, users.email, users.name, memberships.role FROM memberships
JOIN users ON users.id = memberships.user_id
WHERE memberships.org_id = ? ORDER BY users.id;

-- name: AddMembership :exec
INSERT INTO memberships (org_id, user_id, role) VALUES (?, ?, ?);

-- name: GetMembership :one
SELECT memberships.role, orgs.id AS org_id, orgs.slug, orgs.name FROM memberships
JOIN orgs ON orgs.id = memberships.org_id
WHERE orgs.slug = ? AND memberships.user_id = ?;

-- name: ListMemberships :many
SELECT orgs.slug, orgs.name, memberships.role FROM memberships
JOIN orgs ON orgs.id = memberships.org_id
WHERE memberships.user_id = ? ORDER BY orgs.slug;

-- name: CreateSession :exec
INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?);

-- name: GetSessionUser :one
SELECT users.* FROM sessions JOIN users ON users.id = sessions.user_id
WHERE sessions.token_hash = ? AND sessions.expires_at > ?;

-- name: DeleteSession :exec
DELETE FROM sessions WHERE token_hash = ?;

-- name: CreatePasswordReset :exec
INSERT INTO password_resets (token_hash, user_id, expires_at) VALUES (?, ?, ?);

-- name: UsePasswordReset :execrows
UPDATE password_resets SET used = TRUE WHERE token_hash = ? AND used = FALSE AND expires_at > ?;

-- name: GetPasswordReset :one
SELECT user_id FROM password_resets WHERE token_hash = ?;

-- name: CreateEvent :execlastid
INSERT INTO events (org_id, slug, title, summary, venue, starts_at, published, capacity, price_cents)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);

-- name: ListEvents :many
SELECT id, slug, title, venue, starts_at FROM events
WHERE org_id = ? AND published = TRUE
ORDER BY starts_at, id;

-- name: ListAllEvents :many
SELECT id, slug, title, venue, starts_at, published FROM events
WHERE org_id = ?
ORDER BY starts_at, id;

-- name: SetConfirmationTemplate :exec
INSERT INTO event_mails (event_id, template) VALUES (?, ?)
ON DUPLICATE KEY UPDATE template = VALUES(template);

-- name: GetConfirmationTemplate :one
SELECT template FROM event_mails WHERE event_id = ?;

-- name: GetEvent :one
SELECT * FROM events WHERE id = ? AND org_id = ?;

-- name: GetEventByID :one
SELECT * FROM events WHERE id = ?;

-- name: GetEventBySlug :one
SELECT events.*, orgs.name AS org_name FROM events JOIN orgs ON orgs.id = events.org_id
WHERE orgs.slug = ? AND events.slug = ?;

-- name: UpdateEvent :exec
UPDATE events SET title = ?, summary = ?, venue = ?, starts_at = ?, published = ?, capacity = ?, price_cents = ?
WHERE id = ? AND org_id = ?;

-- name: ListOrgEventsFull :many
SELECT * FROM events WHERE org_id = ? ORDER BY id;

-- name: GetEventIDBySlug :one
SELECT id FROM events WHERE org_id = ? AND slug = ?;

-- name: ListOrgCoupons :many
SELECT coupons.code, coupons.discount_pct, coupons.max_uses, events.slug AS event_slug
FROM coupons JOIN events ON events.id = coupons.event_id
WHERE events.org_id = ? ORDER BY coupons.id;

-- name: ListUsersFull :many
SELECT * FROM users ORDER BY id;

-- name: GetCoupon :one
SELECT * FROM coupons WHERE event_id = ? AND code = ?;

-- name: CreateCoupon :exec
INSERT INTO coupons (event_id, code, discount_pct, max_uses) VALUES (?, ?, ?, ?);

-- name: TakeCoupon :execrows
UPDATE coupons SET used = used + 1 WHERE id = ? AND used < max_uses;

-- name: ReleaseCoupon :exec
UPDATE coupons SET used = used - 1 WHERE id = ? AND used > 0;

-- name: CancelTicket :execrows
UPDATE tickets SET status = 'cancelled' WHERE id = ? AND user_id = ? AND status IN ('pending', 'paid');

-- name: FreeSeat :exec
UPDATE events SET sold = sold - 1 WHERE id = ? AND sold > 0;

-- name: CheckInTicket :execrows
UPDATE tickets SET status = 'checked_in' WHERE id = ? AND status = 'paid';

-- name: CountTickets :one
SELECT COUNT(*) FROM tickets WHERE event_id = ? AND status <> 'cancelled';

-- name: CreateTicket :execlastid
INSERT INTO tickets (reference, event_id, user_id, holder_name, price_cents, status, created_at) VALUES (?, ?, ?, ?, ?, ?, ?);

-- name: TakeSeat :execrows
UPDATE events SET sold = sold + 1 WHERE id = ? AND sold < capacity;

-- name: SetSold :exec
UPDATE events SET sold = ? WHERE id = ?;

-- name: GetTicket :one
SELECT tickets.*, events.title AS event_title, events.starts_at, events.venue
FROM tickets JOIN events ON events.id = tickets.event_id
WHERE tickets.id = ?;

-- name: GetUserTicket :one
SELECT tickets.*, events.title AS event_title, events.starts_at, events.venue
FROM tickets JOIN events ON events.id = tickets.event_id
WHERE tickets.id = ? AND tickets.user_id = ?;

-- name: ListUserTickets :many
SELECT tickets.id, tickets.reference, tickets.status, tickets.holder_name, tickets.price_cents, events.title AS event_title, events.starts_at
FROM tickets JOIN events ON events.id = tickets.event_id
WHERE tickets.user_id = ? ORDER BY events.starts_at, tickets.id;

-- name: SetTicketStatus :execrows
UPDATE tickets SET status = ? WHERE id = ?;

-- name: CountAttendees :one
SELECT COUNT(*) FROM tickets WHERE event_id = ? AND status <> 'cancelled';

-- name: ListAttendees :many
SELECT tickets.id, tickets.holder_name, users.email, tickets.status
FROM tickets JOIN users ON users.id = tickets.user_id
WHERE tickets.event_id = ? AND tickets.status <> 'cancelled'
ORDER BY tickets.id LIMIT ? OFFSET ?;

-- name: CreateSlide :exec
INSERT INTO slides (event_id, name, size, uploaded_by, created_at) VALUES (?, ?, ?, ?, ?)
ON DUPLICATE KEY UPDATE size = VALUES(size), uploaded_by = VALUES(uploaded_by), created_at = VALUES(created_at);

-- name: ListSlides :many
SELECT name, size, created_at FROM slides WHERE event_id = ? ORDER BY name;

-- name: CreateWebhook :execlastid
INSERT INTO webhooks (org_id, url, secret) VALUES (?, ?, ?);

-- name: ListWebhooks :many
SELECT * FROM webhooks WHERE org_id = ? ORDER BY id;

-- name: EnqueueJob :exec
INSERT INTO jobs (kind, payload, run_at) VALUES (?, ?, ?);

-- name: ClaimJob :one
SELECT * FROM jobs WHERE done = FALSE AND run_at <= ? ORDER BY run_at, id LIMIT 1 FOR UPDATE SKIP LOCKED;

-- name: FinishJob :exec
UPDATE jobs SET done = TRUE, attempts = attempts + 1, last_error = NULL WHERE id = ?;

-- name: RetryJob :exec
UPDATE jobs SET attempts = attempts + 1, run_at = ?, last_error = ?, done = (attempts >= 4) WHERE id = ?;

-- name: AddAudit :exec
INSERT INTO audit_log (at, actor_id, org_id, action, detail) VALUES (?, ?, ?, ?, ?);

-- name: ListAudit :many
SELECT * FROM audit_log ORDER BY id DESC LIMIT 200;
