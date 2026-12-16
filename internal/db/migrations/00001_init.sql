-- +goose Up
CREATE TABLE orgs (
  id   BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  slug VARCHAR(64)     NOT NULL,
  name VARCHAR(200)    NOT NULL,
  UNIQUE KEY orgs_slug (slug)
);

CREATE TABLE users (
  id             BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  email          VARCHAR(254)    NOT NULL,
  name           VARCHAR(200)    NOT NULL,
  password_hash  VARCHAR(255)    NOT NULL DEFAULT '',
  oidc_subject   VARCHAR(255)    NULL,
  platform_admin BOOLEAN         NOT NULL DEFAULT FALSE,
  bio            VARCHAR(2000)   NOT NULL DEFAULT '',
  UNIQUE KEY users_email (email),
  UNIQUE KEY users_oidc (oidc_subject)
);

CREATE TABLE memberships (
  org_id  BIGINT UNSIGNED NOT NULL,
  user_id BIGINT UNSIGNED NOT NULL,
  role    ENUM('owner', 'organizer', 'speaker') NOT NULL,
  PRIMARY KEY (org_id, user_id),
  CONSTRAINT memberships_org FOREIGN KEY (org_id) REFERENCES orgs (id),
  CONSTRAINT memberships_user FOREIGN KEY (user_id) REFERENCES users (id)
);

CREATE TABLE sessions (
  token_hash BINARY(32)      NOT NULL PRIMARY KEY,
  user_id    BIGINT UNSIGNED NOT NULL,
  expires_at DATETIME(6)     NOT NULL,
  CONSTRAINT sessions_user FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
);

CREATE TABLE password_resets (
  token_hash BINARY(32)      NOT NULL PRIMARY KEY,
  user_id    BIGINT UNSIGNED NOT NULL,
  expires_at DATETIME(6)     NOT NULL,
  used       BOOLEAN         NOT NULL DEFAULT FALSE,
  CONSTRAINT password_resets_user FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
);

CREATE TABLE events (
  id          BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  org_id      BIGINT UNSIGNED NOT NULL,
  slug        VARCHAR(100)    NOT NULL,
  title       VARCHAR(200)    NOT NULL,
  summary     TEXT            NOT NULL,
  venue       VARCHAR(200)    NOT NULL,
  starts_at   DATETIME        NOT NULL,
  published   BOOLEAN         NOT NULL DEFAULT FALSE,
  capacity    INT UNSIGNED    NOT NULL DEFAULT 100,
  sold        INT UNSIGNED    NOT NULL DEFAULT 0,
  price_cents INT UNSIGNED    NOT NULL DEFAULT 0,
  UNIQUE KEY events_org_slug (org_id, slug),
  KEY events_org_starts (org_id, starts_at),
  CONSTRAINT events_org FOREIGN KEY (org_id) REFERENCES orgs (id)
);

CREATE TABLE coupons (
  id           BIGINT UNSIGNED  NOT NULL AUTO_INCREMENT PRIMARY KEY,
  event_id     BIGINT UNSIGNED  NOT NULL,
  code         VARCHAR(64)      NOT NULL,
  discount_pct TINYINT UNSIGNED NOT NULL,
  max_uses     INT UNSIGNED     NOT NULL DEFAULT 0,
  used         INT UNSIGNED     NOT NULL DEFAULT 0,
  UNIQUE KEY coupons_event_code (event_id, code),
  CONSTRAINT coupons_event FOREIGN KEY (event_id) REFERENCES events (id)
);

CREATE TABLE tickets (
  id          BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  reference   CHAR(9)         NOT NULL,
  event_id    BIGINT UNSIGNED NOT NULL,
  user_id     BIGINT UNSIGNED NOT NULL,
  holder_name VARCHAR(200)    NOT NULL,
  price_cents INT UNSIGNED    NOT NULL,
  status      ENUM('pending', 'paid', 'checked_in', 'cancelled') NOT NULL,
  created_at  DATETIME(6)     NOT NULL,
  KEY tickets_user (user_id),
  KEY tickets_event (event_id),
  CONSTRAINT tickets_event FOREIGN KEY (event_id) REFERENCES events (id),
  CONSTRAINT tickets_user FOREIGN KEY (user_id) REFERENCES users (id)
);

CREATE TABLE event_mails (
  event_id BIGINT UNSIGNED NOT NULL PRIMARY KEY,
  template TEXT            NOT NULL,
  CONSTRAINT event_mails_event FOREIGN KEY (event_id) REFERENCES events (id) ON DELETE CASCADE
);

CREATE TABLE reports (
  org_id     BIGINT UNSIGNED NOT NULL PRIMARY KEY,
  created_at DATETIME(6)     NOT NULL,
  body       MEDIUMTEXT      NOT NULL,
  CONSTRAINT reports_org FOREIGN KEY (org_id) REFERENCES orgs (id)
);

CREATE TABLE slides (
  id          BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  event_id    BIGINT UNSIGNED NOT NULL,
  name        VARCHAR(255)    NOT NULL,
  size        BIGINT          NOT NULL,
  uploaded_by BIGINT UNSIGNED NOT NULL,
  created_at  DATETIME(6)     NOT NULL,
  UNIQUE KEY slides_event_name (event_id, name),
  CONSTRAINT slides_event FOREIGN KEY (event_id) REFERENCES events (id),
  CONSTRAINT slides_user FOREIGN KEY (uploaded_by) REFERENCES users (id)
);

CREATE TABLE webhooks (
  id      BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  org_id  BIGINT UNSIGNED NOT NULL,
  url     VARCHAR(2000)   NOT NULL,
  secret  VARCHAR(100)    NOT NULL,
  CONSTRAINT webhooks_org FOREIGN KEY (org_id) REFERENCES orgs (id)
);

CREATE TABLE jobs (
  id         BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  kind       VARCHAR(50)     NOT NULL,
  payload    JSON            NOT NULL,
  run_at     DATETIME(6)     NOT NULL,
  attempts   INT UNSIGNED    NOT NULL DEFAULT 0,
  done       BOOLEAN         NOT NULL DEFAULT FALSE,
  last_error TEXT            NULL,
  KEY jobs_pending (done, run_at)
);

CREATE TABLE audit_log (
  id         BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  at         DATETIME(6)     NOT NULL,
  actor_id   BIGINT UNSIGNED NULL,
  org_id     BIGINT UNSIGNED NULL,
  action     VARCHAR(100)    NOT NULL,
  detail     JSON            NOT NULL
);

-- +goose Down
DROP TABLE audit_log;
DROP TABLE jobs;
DROP TABLE webhooks;
DROP TABLE slides;
DROP TABLE tickets;
DROP TABLE coupons;
DROP TABLE events;
DROP TABLE password_resets;
DROP TABLE sessions;
DROP TABLE memberships;
DROP TABLE users;
DROP TABLE orgs;
