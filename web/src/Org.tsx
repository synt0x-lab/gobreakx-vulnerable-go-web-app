import { useCallback, useEffect, useState, type FormEvent } from "react";
import {
  api,
  message,
  when,
  type AttendeePage,
  type Event,
  type EventInput,
  type EventItem,
  type Member,
  type Membership,
  type Slide,
  type Webhook,
} from "./api";

const organizer = (m: Membership) => m.role === "owner" || m.role === "organizer";

const owner = (m: Membership) => m.role === "owner";

export function Org({ membership: m }: { membership: Membership }) {
  const [q, setQ] = useState("");
  const [items, setItems] = useState<EventItem[]>([]);
  const [selected, setSelected] = useState<number | null>(null);
  const [error, setError] = useState("");

  const load = useCallback(
    (term: string) => {
      api.orgEvents(m.org, term).then(
        (list) => {
          setItems(list);
          setError("");
        },
        (e: unknown) => setError(message(e)),
      );
    },
    [m.org],
  );
  useEffect(() => load(""), [load]);

  return (
    <section>
      <h2>
        {m.name} <span className="meta">({m.role})</span>
      </h2>
      <form
        className="search"
        onSubmit={(e) => {
          e.preventDefault();
          load(q);
        }}
      >
        <input type="search" placeholder="Search events" value={q} onChange={(e) => setQ(e.target.value)} />
        <button type="submit">Search</button>
      </form>
      {error && <p className="error">{error}</p>}
      <ul className="events">
        {items.map((ev) => (
          <li key={ev.id}>
            <button type="button" className="link" onClick={() => setSelected(ev.id)}>
              {ev.title}
            </button>
            <span className="meta">
              {when(ev.startsAt)} · {ev.venue}
            </span>
          </li>
        ))}
      </ul>
      {selected !== null && <EventPanel key={selected} m={m} id={selected} onSaved={() => load(q)} />}
      {organizer(m) && (
        <>
          <NewEvent m={m} onCreated={(id) => { load(q); setSelected(id); }} />
          <BulkImport m={m} onImported={() => load(q)} />
          <CheckIn m={m} />
          <Webhooks m={m} />
        </>
      )}
      {owner(m) && <Settings m={m} />}
    </section>
  );
}

const blank: EventInput = {
  slug: "",
  title: "",
  summary: "",
  venue: "",
  startsAt: new Date(Date.now() + 14 * 864e5).toISOString(),
  published: false,
  capacity: 50,
  priceCents: 0,
};

function EventForm({ initial, onSubmit, label }: { initial: EventInput; onSubmit: (e: EventInput) => void; label: string }) {
  const [e, setE] = useState(initial);
  const set = <K extends keyof EventInput>(k: K, v: EventInput[K]) => setE((prev) => ({ ...prev, [k]: v }));
  const submit = (ev: FormEvent) => {
    ev.preventDefault();
    onSubmit(e);
  };
  return (
    <form onSubmit={submit} className="grid">
      <label>
        Title <input value={e.title} onChange={(x) => set("title", x.target.value)} required />
      </label>
      <label>
        Slug <input value={e.slug} pattern="[a-z0-9]+(-[a-z0-9]+)*" onChange={(x) => set("slug", x.target.value)} required />
      </label>
      <label>
        Venue <input value={e.venue} onChange={(x) => set("venue", x.target.value)} />
      </label>
      <label>
        Starts{" "}
        <input
          type="datetime-local"
          value={e.startsAt.slice(0, 16)}
          onChange={(x) => set("startsAt", new Date(x.target.value).toISOString())}
          required
        />
      </label>
      <label>
        Seats <input type="number" min={0} value={e.capacity} onChange={(x) => set("capacity", Number(x.target.value))} />
      </label>
      <label>
        Price (cents) <input type="number" min={0} value={e.priceCents} onChange={(x) => set("priceCents", Number(x.target.value))} />
      </label>
      <label className="wide">
        Description (Markdown) <textarea rows={6} value={e.summary} onChange={(x) => set("summary", x.target.value)} />
      </label>
      <label>
        <input type="checkbox" checked={e.published} onChange={(x) => set("published", x.target.checked)} /> Published
      </label>
      <button type="submit">{label}</button>
    </form>
  );
}

function NewEvent({ m, onCreated }: { m: Membership; onCreated: (id: number) => void }) {
  const [url, setUrl] = useState("");
  const [error, setError] = useState("");
  const [preview, setPreview] = useState("");

  const doImport = (e: FormEvent) => {
    e.preventDefault();
    setPreview("");
    fetch(`/api/v1/orgs/${encodeURIComponent(m.org)}/events/import`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url }),
    })
      .then(async (resp) => {
        const body = (await resp.json()) as Event & { error?: string; preview?: string };
        if (!resp.ok) {
          setError(body.error ?? `HTTP ${resp.status}`);
          setPreview(body.preview ?? "");
          return;
        }
        setError("");
        onCreated(body.id);
      })
      .catch((err: unknown) => setError(message(err)));
  };
  return (
    <div className="card">
      <h3>New event</h3>
      <EventForm
        initial={blank}
        label="Create"
        onSubmit={(e) => api.createEvent(m.org, e).then((ev) => onCreated(ev.id), (err: unknown) => setError(message(err)))}
      />
      <PartnerFeed m={m} onCreated={onCreated} />
      <h3>Import from a URL</h3>
      <form className="row" onSubmit={doImport}>
        <input type="url" placeholder="https://partner.example/feeds/event.json" value={url} onChange={(e) => setUrl(e.target.value)} required />
        <button type="submit">Import</button>
      </form>
      {error && <p className="error">{error}</p>}
      {preview && <pre className="preview">{preview}</pre>}
    </div>
  );
}

function EventPanel({ m, id, onSaved }: { m: Membership; id: number; onSaved: () => void }) {
  const [event, setEvent] = useState<Event | null>(null);
  const [error, setError] = useState("");

  useEffect(() => {
    api.orgEvent(m.org, id).then(setEvent, (e: unknown) => setError(message(e)));
  }, [m.org, id]);

  if (error) return <p className="error">{error}</p>;
  if (!event) return null;
  return (
    <div className="card">
      <h3>
        {event.title} <span className="meta">{event.sold}/{event.capacity} sold</span>
      </h3>
      {organizer(m) && (
        <EventForm
          initial={event}
          label="Save"
          onSubmit={(e) =>
            api.updateEvent(m.org, id, e).then(
              (saved) => {
                setEvent(saved);
                onSaved();
              },
              (err: unknown) => setError(message(err)),
            )
          }
        />
      )}
      {organizer(m) && !event.published && <PreviewLink m={m} id={id} />}
      <Slides m={m} id={id} />
      {organizer(m) && <ConfirmationMail m={m} id={id} />}
      {organizer(m) && <Attendees m={m} id={id} />}
    </div>
  );
}

function Slides({ m, id }: { m: Membership; id: number }) {
  const [slides, setSlides] = useState<Slide[]>([]);
  const [file, setFile] = useState<File | null>(null);
  const [name, setName] = useState("");
  const [error, setError] = useState("");

  const refresh = useCallback(() => {
    api.slides(m.org, id).then(setSlides, () => setSlides([]));
  }, [m.org, id]);
  useEffect(refresh, [refresh]);

  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (!file) return;
    api.upload(m.org, id, file, name).then(refresh, (err: unknown) => setError(message(err)));
  };
  return (
    <>
      <h4>Slides</h4>
      <ul>
        {slides.map((s) => (
          <li key={s.name}>
            <a href={api.slideURL(m.org, id, s.name)}>{s.name}</a> <span className="meta">{s.size} bytes</span>
          </li>
        ))}
        {slides.length === 0 && <li className="meta">No slides yet.</li>}
      </ul>
      <form className="row" onSubmit={submit}>
        <input type="file" onChange={(e) => setFile(e.target.files?.[0] ?? null)} required />
        <input placeholder="File name (optional)" value={name} onChange={(e) => setName(e.target.value)} />
        <button type="submit">Upload</button>
      </form>
      {error && <p className="error">{error}</p>}
    </>
  );
}

function Attendees({ m, id }: { m: Membership; id: number }) {
  const [page, setPage] = useState(1);
  const [sort, setSort] = useState("ticket");
  const [data, setData] = useState<AttendeePage | null>(null);

  useEffect(() => {
    api.attendees(m.org, id, page, sort).then(setData, () => setData(null));
  }, [m.org, id, page, sort]);

  if (!data) return null;
  return (
    <>
      <h4>
        Attendees ({data.total}){" "}
        <select aria-label="Sort attendees" value={sort} onChange={(e) => { setSort(e.target.value); setPage(1); }}>
          <option value="ticket">by ticket</option>
          <option value="name">by name</option>
          <option value="email">by e-mail</option>
          <option value="status">by status</option>
          <option value="-ticket">newest first</option>
        </select>
      </h4>
      <table>
        <tbody>
          {data.attendees.map((a) => (
            <tr key={a.ticketId}>
              <td>#{a.ticketId}</td>
              <td>{a.holderName}</td>
              <td>{a.email}</td>
              <td>{a.status}</td>
            </tr>
          ))}
        </tbody>
      </table>
      {data.pages > 1 && (
        <div className="row">
          <button type="button" disabled={page <= 1} onClick={() => setPage(page - 1)}>
            Previous
          </button>
          <span>
            {page} / {data.pages}
          </span>
          <button type="button" disabled={page >= data.pages} onClick={() => setPage(page + 1)}>
            Next
          </button>
        </div>
      )}
    </>
  );
}

function CheckIn({ m }: { m: Membership }) {
  const [code, setCode] = useState("");
  const [result, setResult] = useState("");
  const submit = (e: FormEvent) => {
    e.preventDefault();
    api.checkIn(m.org, code).then(
      (t) => setResult(`Checked in: ${t.holderName}, ${t.eventTitle}`),
      (err: unknown) => setResult(message(err)),
    );
  };
  return (
    <div className="card">
      <h3>Check-in</h3>
      <form className="row" onSubmit={submit}>
        <input placeholder="Entry code" value={code} onChange={(e) => setCode(e.target.value)} required />
        <button type="submit">Check in</button>
      </form>
      {result && <p className="note">{result}</p>}
    </div>
  );
}

function Webhooks({ m }: { m: Membership }) {
  const [hooks, setHooks] = useState<Webhook[]>([]);
  const [url, setUrl] = useState("");
  const [error, setError] = useState("");

  const refresh = useCallback(() => {
    api.webhooks(m.org).then(setHooks, (e: unknown) => setError(message(e)));
  }, [m.org]);
  useEffect(refresh, [refresh]);

  const submit = (e: FormEvent) => {
    e.preventDefault();
    api.createWebhook(m.org, url).then(() => {
      setUrl("");
      refresh();
    }, (err: unknown) => setError(message(err)));
  };
  return (
    <div className="card">
      <h3>Webhooks</h3>
      <p className="meta">Called with a signed JSON body (X-Signature, HMAC-SHA256) when a ticket is paid.</p>
      <ul>
        {hooks.map((h) => (
          <li key={h.id}>
            {h.url} <code>{h.secret}</code>
          </li>
        ))}
      </ul>
      <form className="row" onSubmit={submit}>
        <input type="url" placeholder="https://example.org/hooks" value={url} onChange={(e) => setUrl(e.target.value)} required />
        <button type="submit">Add</button>
      </form>
      {error && <p className="error">{error}</p>}
    </div>
  );
}

function PartnerFeed({ m, onCreated }: { m: Membership; onCreated: (id: number) => void }) {
  const [feed, setFeed] = useState("");
  const [error, setError] = useState("");
  const submit = (e: FormEvent) => {
    e.preventDefault();
    api.importPartnerFeed(m.org, feed).then(
      (ev) => {
        setError("");
        setFeed("");
        onCreated(ev.id);
      },
      (err: unknown) => setError(message(err)),
    );
  };
  return (
    <>
      <h3>Import a partner event</h3>
      <form className="row" onSubmit={submit}>
        <input placeholder="rust-meetup.json" value={feed} onChange={(e) => setFeed(e.target.value)} required />
        <button type="submit">Import</button>
      </form>
      {error && <p className="error">{error}</p>}
    </>
  );
}

function BulkImport({ m, onImported }: { m: Membership; onImported: () => void }) {
  const [file, setFile] = useState<File | null>(null);
  const [result, setResult] = useState("");
  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (!file) return;
    api.bulkImport(m.org, file).then(
      (items) => {
        setResult(`${items.length} events created as drafts.`);
        onImported();
      },
      (err: unknown) => setResult(message(err)),
    );
  };
  return (
    <div className="card">
      <h3>Import events from CSV</h3>
      <p className="meta">
        Columns: <code>slug,title,venue,starts_at,capacity,price_cents</code>; at most 500 rows, all or nothing.
      </p>
      <form className="row" onSubmit={submit}>
        <input type="file" accept=".csv,text/csv" onChange={(e) => setFile(e.target.files?.[0] ?? null)} required />
        <button type="submit">Import</button>
      </form>
      {result && <p className="note">{result}</p>}
    </div>
  );
}

function PreviewLink({ m, id }: { m: Membership; id: number }) {
  const [url, setUrl] = useState("");
  const [error, setError] = useState("");
  return (
    <p className="row">
      <button
        type="button"
        className="secondary"
        onClick={() => api.previewLink(m.org, id).then((l) => setUrl(l.url), (e: unknown) => setError(message(e)))}
      >
        Share a preview
      </button>
      {url && <input readOnly value={url} aria-label="Preview link" onFocus={(e) => e.target.select()} />}
      {error && <span className="error">{error}</span>}
    </p>
  );
}

function ConfirmationMail({ m, id }: { m: Membership; id: number }) {
  const [template, setTemplate] = useState("");
  const [preview, setPreview] = useState("");
  const [note, setNote] = useState("");

  useEffect(() => {
    api.confirmationMail(m.org, id).then((t) => setTemplate(t.template), () => setTemplate(""));
  }, [m.org, id]);

  return (
    <>
      <h4>Confirmation e-mail</h4>
      <p className="meta">
        Sent with every ticket. Fields: <code>{"{{.HolderName}}"}</code>, <code>{"{{.EventTitle}}"}</code>,{" "}
        <code>{"{{.StartsAt}}"}</code>, <code>{"{{.Venue}}"}</code>, <code>{"{{.Reference}}"}</code>.
      </p>
      <textarea rows={6} value={template} onChange={(e) => setTemplate(e.target.value)} aria-label="Template" />
      <div className="row">
        <button
          type="button"
          className="secondary"
          onClick={() =>
            api.previewConfirmationMail(m.org, id, template).then(
              (p) => { setPreview(p.body); setNote(""); },
              (e: unknown) => setNote(message(e)),
            )
          }
        >
          Preview
        </button>
        <button
          type="button"
          onClick={() =>
            api.setConfirmationMail(m.org, id, template).then(
              () => setNote("Saved."),
              (e: unknown) => setNote(message(e)),
            )
          }
        >
          Save
        </button>
        {note && <span className="note">{note}</span>}
      </div>
      {preview && <pre className="preview">{preview}</pre>}
    </>
  );
}

function Settings({ m }: { m: Membership }) {
  const [name, setName] = useState(m.name);
  const [members, setMembers] = useState<Member[]>([]);
  const [email, setEmail] = useState("");
  const [role, setRole] = useState("organizer");
  const [backup, setBackup] = useState<File | null>(null);
  const [note, setNote] = useState("");

  const refresh = useCallback(() => {
    api.members(m.org).then(setMembers, (e: unknown) => setNote(message(e)));
  }, [m.org]);
  useEffect(refresh, [refresh]);

  const fail = (e: unknown) => setNote(message(e));
  return (
    <div className="card">
      <h3>Organization settings</h3>
      <form
        className="row"
        onSubmit={(e) => {
          e.preventDefault();
          api.renameOrg(m.org, name).then(() => setNote("Renamed; reload to see the new name everywhere."), fail);
        }}
      >
        <input aria-label="Organization name" value={name} onChange={(e) => setName(e.target.value)} required maxLength={200} />
        <button type="submit">Rename</button>
      </form>

      <h4>Members</h4>
      <table>
        <tbody>
          {members.map((x) => (
            <tr key={x.userId}>
              <td>{x.name}</td>
              <td>{x.email}</td>
              <td>{x.role}</td>
            </tr>
          ))}
        </tbody>
      </table>
      <form
        className="row"
        onSubmit={(e) => {
          e.preventDefault();
          api.addMember(m.org, email, role).then(() => { setEmail(""); refresh(); }, fail);
        }}
      >
        <input type="email" placeholder="E-mail of an existing account" value={email} onChange={(e) => setEmail(e.target.value)} required />
        <select aria-label="Role" value={role} onChange={(e) => setRole(e.target.value)}>
          <option value="organizer">organizer</option>
          <option value="speaker">speaker</option>
        </select>
        <button type="submit">Add or change</button>
      </form>

      <h4>Sales report</h4>
      <p className="row">
        <button type="button" className="secondary" onClick={() => api.requestReport(m.org).then(() => setNote("The report is being prepared."), fail)}>
          Prepare a new report
        </button>
        <a href={api.reportURL(m.org)}>Download the latest (CSV)</a>
      </p>

      <h4>Backup</h4>
      <p className="row">
        <a href={api.backupURL(m.org)} download>
          Download a backup
        </a>
      </p>
      <form
        className="row"
        onSubmit={(e) => {
          e.preventDefault();
          if (backup) api.restoreBackup(m.org, backup).then((r) => setNote(`Restored ${r.restored}, skipped ${r.skipped}.`), fail);
        }}
      >
        <input type="file" onChange={(e) => setBackup(e.target.files?.[0] ?? null)} required />
        <button type="submit">Restore</button>
      </form>
      {note && <p className="note">{note}</p>}
    </div>
  );
}
