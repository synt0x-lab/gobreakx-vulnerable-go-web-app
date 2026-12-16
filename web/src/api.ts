// Types and calls of the Breakpoint Events API (api/openapi.yaml).

export interface Membership {
  org: string;
  name: string;
  role: "owner" | "organizer" | "speaker";
}

export interface Me {
  id: number;
  email: string;
  name: string;
  platformAdmin: boolean;
  memberships: Membership[];
}

export interface PublicEvent {
  id: number;
  org: string;
  orgName: string;
  slug: string;
  title: string;
  venue: string;
  startsAt: string;
  seatsLeft: number;
  priceCents: number;
}

export interface EventItem {
  id: number;
  title: string;
  venue: string;
  startsAt: string;
}

export interface EventInput {
  slug: string;
  title: string;
  summary: string;
  venue: string;
  startsAt: string;
  published: boolean;
  capacity: number;
  priceCents: number;
}

export interface Event extends EventInput {
  id: number;
  sold: number;
}

export interface Ticket {
  id: number;
  reference: string;
  eventId: number;
  eventTitle: string;
  startsAt: string;
  venue: string;
  holderName: string;
  priceCents: number;
  status: "pending" | "paid" | "checked_in" | "cancelled";
}

export interface TicketSummary {
  id: number;
  reference: string;
  priceCents: number;
  eventTitle: string;
  startsAt: string;
  holderName: string;
  status: string;
}

export interface Attendee {
  ticketId: number;
  holderName: string;
  email: string;
  status: string;
}

export interface AttendeePage {
  attendees: Attendee[];
  page: number;
  pages: number;
  total: number;
}

export interface Slide {
  name: string;
  size: number;
  uploaded: string;
}

export interface Webhook {
  id: number;
  url: string;
  secret: string;
}

export interface Speaker {
  name: string;
  bio: string;
}

export interface Member {
  userId: number;
  email: string;
  name: string;
  role: string;
}

export interface AdminUser {
  id: number;
  email: string;
  name: string;
  platformAdmin: boolean;
}

export interface AuditEntry {
  id: number;
  at: string;
  actorId?: number;
  orgId?: number;
  action: string;
  detail: Record<string, unknown>;
}

/** The payment provider's checkout page (the partner sandbox locally). */
export const checkoutURL = "http://localhost:8090/checkout";

export class HttpError extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message);
  }
}

async function call<T>(path: string, init?: RequestInit): Promise<T> {
  const resp = await fetch(path, { credentials: "same-origin", ...init });
  if (!resp.ok) {
    let message = `HTTP ${resp.status}`;
    try {
      const body = (await resp.json()) as { error?: string };
      if (body.error) message = body.error;
    } catch {
      // not JSON
    }
    throw new HttpError(resp.status, message);
  }
  if (resp.status === 202 || resp.status === 204) return undefined as T;
  return (await resp.json()) as T;
}

function send<T>(method: string, path: string, body?: unknown): Promise<T> {
  return call<T>(path, {
    method,
    headers: { "Content-Type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
}

const org = (slug: string) => `/api/v1/orgs/${encodeURIComponent(slug)}`;

export const api = {
  me: () => call<Me>("/api/v1/me"),
  signIn: (email: string, password: string) => send<Me>("POST", "/api/v1/session", { email, password }),
  signOut: () => send<void>("DELETE", "/api/v1/session"),
  requestReset: (email: string) => send<void>("POST", "/api/v1/password-reset", { email }),
  confirmReset: (token: string, password: string) =>
    send<void>("POST", "/api/v1/password-reset/confirm", { token, password }),
  createToken: () => send<{ token: string }>("POST", "/api/v1/tokens"),

  updateProfile: (name: string) => send<Me>("PATCH", "/api/v1/me", { name }),
  bio: () => call<{ bio: string }>("/api/v1/me/bio"),
  setBio: (bio: string) => send<{ bio: string }>("PUT", "/api/v1/me/bio", { bio }),

  publicEvents: () => call<PublicEvent[]>("/api/v1/events"),
  speakers: (eventId: number) => call<Speaker[]>(`/api/v1/events/${eventId}/speakers`),
  cancelTicket: (id: number) => send<void>("DELETE", `/api/v1/tickets/${id}`),
  buy: (eventId: number, holderName: string, coupon: string) =>
    send<Ticket>("POST", `/api/v1/events/${eventId}/tickets`, { holderName, coupon: coupon || undefined }),
  tickets: () => call<TicketSummary[]>("/api/v1/tickets"),
  ticket: (id: number) => call<Ticket>(`/api/v1/tickets/${id}`),
  checkinCode: (id: number) => call<{ token: string }>(`/api/v1/tickets/${id}/checkin-token`),

  orgEvents: (slug: string, q: string) =>
    call<EventItem[]>(q ? `${org(slug)}/events?q=${encodeURIComponent(q)}` : `${org(slug)}/events`),
  orgEvent: (slug: string, id: number) => call<Event>(`${org(slug)}/events/${id}`),
  createEvent: (slug: string, e: EventInput) => send<Event>("POST", `${org(slug)}/events`, e),
  updateEvent: (slug: string, id: number, e: EventInput) => send<Event>("PUT", `${org(slug)}/events/${id}`, e),
  importEvent: (slug: string, url: string) => send<Event>("POST", `${org(slug)}/events/import`, { url }),
  attendees: (slug: string, id: number, page: number, sort = "") =>
    call<AttendeePage>(
      `${org(slug)}/events/${id}/attendees?page=${page}${sort ? `&sort=${encodeURIComponent(sort)}` : ""}`,
    ),
  slides: (slug: string, id: number) => call<Slide[]>(`${org(slug)}/events/${id}/slides`),
  upload: (slug: string, id: number, file: File, name: string) => {
    const form = new FormData();
    form.append("file", file);
    if (name) form.append("name", name);
    return call<Slide>(`${org(slug)}/events/${id}/slides`, { method: "POST", body: form });
  },
  slideURL: (slug: string, id: number, name: string) =>
    `${org(slug)}/events/${id}/slides/${encodeURIComponent(name)}`,
  checkIn: (slug: string, token: string) => send<Ticket>("POST", `${org(slug)}/checkin`, { token }),
  members: (slug: string) => call<Member[]>(`${org(slug)}/members`),
  addMember: (slug: string, email: string, role: string) =>
    send<Member>("POST", `${org(slug)}/members`, { email, role }),
  renameOrg: (slug: string, name: string) => send<Membership>("PATCH", org(slug), { name }),
  requestReport: (slug: string) => send<void>("POST", `${org(slug)}/reports`),
  reportURL: (slug: string) => `${org(slug)}/reports/latest`,
  backupURL: (slug: string) => `${org(slug)}/backup`,
  restoreBackup: (slug: string, file: File) =>
    call<{ restored: number; skipped: number }>(`${org(slug)}/backup`, {
      method: "PUT",
      headers: { "Content-Type": "application/octet-stream" },
      body: file,
    }),
  confirmationMail: (slug: string, id: number) =>
    call<{ template: string }>(`${org(slug)}/events/${id}/confirmation-mail`),
  setConfirmationMail: (slug: string, id: number, template: string) =>
    send<{ template: string }>("PUT", `${org(slug)}/events/${id}/confirmation-mail`, { template }),
  previewConfirmationMail: (slug: string, id: number, template: string) =>
    send<{ body: string }>("POST", `${org(slug)}/events/${id}/confirmation-mail/preview`, { template }),
  previewLink: (slug: string, id: number) => call<{ url: string }>(`${org(slug)}/events/${id}/preview-link`),
  bulkImport: (slug: string, file: File) =>
    call<EventItem[]>(`${org(slug)}/events/bulk`, { method: "POST", headers: { "Content-Type": "text/csv" }, body: file }),
  importPartnerFeed: (slug: string, feed: string) =>
    send<Event>("POST", `${org(slug)}/events/import-partner`, { feed }),
  webhooks: (slug: string) => call<Webhook[]>(`${org(slug)}/webhooks`),
  createWebhook: (slug: string, url: string) => send<Webhook>("POST", `${org(slug)}/webhooks`, { url }),

  adminUsers: () => call<AdminUser[]>("/api/v1/admin/users"),
  adminBackupURL: "/api/v1/admin/backup",
  restoreAdminBackup: (file: File) =>
    call<{ restored: number; skipped: number }>("/api/v1/admin/backup", {
      method: "PUT",
      headers: { "Content-Type": "application/octet-stream" },
      body: file,
    }),
  adminAudit: () => call<AuditEntry[]>("/api/v1/admin/audit"),
};

export function message(e: unknown): string {
  return e instanceof Error ? e.message : "Something went wrong.";
}

export function money(cents: number): string {
  return cents === 0 ? "Free" : `€${(cents / 100).toFixed(2)}`;
}

export function when(iso: string): string {
  return new Date(iso).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
}
