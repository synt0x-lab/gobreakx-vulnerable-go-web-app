import { useEffect, useState, type FormEvent } from "react";
import { api, checkoutURL, message, when, type Me, type TicketSummary } from "./api";

/** Tickets lists the user's tickets. cancel, from the link in the
 * confirmation mail, asks to confirm the cancellation of that ticket. */
export function Tickets({ cancel }: { cancel: number }) {
  const [tickets, setTickets] = useState<TicketSummary[] | null>(null);
  const [codes, setCodes] = useState<Record<number, string>>({});
  const [error, setError] = useState("");
  const [asking, setAsking] = useState(cancel);

  const load = () => api.tickets().then(setTickets, (e: unknown) => setError(message(e)));
  useEffect(() => {
    load();
  }, []);

  const doCancel = (id: number) => {
    setAsking(0);
    api.cancelTicket(id).then(load, (e: unknown) => setError(message(e)));
  };

  const showCode = (id: number) => {
    api.checkinCode(id).then(
      (c) => setCodes((prev) => ({ ...prev, [id]: c.token })),
      (e: unknown) => setError(message(e)),
    );
  };

  if (error) return <p className="error">{error}</p>;
  if (!tickets) return null;
  return (
    <section>
      <h2>My tickets</h2>
      {asking > 0 && tickets.some((t) => t.id === asking) && (
        <p className="card note">
          Cancel ticket {tickets.find((t) => t.id === asking)?.reference}?{" "}
          <button type="button" onClick={() => doCancel(asking)}>
            Cancel the ticket
          </button>{" "}
          <button type="button" onClick={() => setAsking(0)}>
            Keep it
          </button>
        </p>
      )}
      {tickets.length === 0 && <p className="card">No tickets yet.</p>}
      <ul className="events">
        {tickets.map((t) => (
          <li key={t.id} className="card">
            <span className="event-title">{t.eventTitle}</span>
            <span className="meta">
              {t.reference} · {t.holderName} · {when(t.startsAt)} · {t.status}
            </span>
            {t.status === "pending" && <a href={`${checkoutURL}?ticket=${t.id}&amount=${t.priceCents}`}>Pay now</a>}
            {t.status === "paid" &&
              (codes[t.id] ? (
                <code className="code">{codes[t.id]}</code>
              ) : (
                <button type="button" onClick={() => showCode(t.id)}>
                  Show entry code
                </button>
              ))}
            {(t.status === "pending" || t.status === "paid") && (
              <button type="button" className="secondary" onClick={() => setAsking(t.id)}>
                Cancel
              </button>
            )}
          </li>
        ))}
      </ul>
    </section>
  );
}

export function Account({ me, onChange }: { me: Me; onChange: (me: Me) => void }) {
  const [token, setToken] = useState("");
  const [error, setError] = useState("");
  const [name, setName] = useState(me.name);
  const [bio, setBio] = useState("");
  const [saved, setSaved] = useState("");
  useEffect(() => {
    api.bio().then((b) => setBio(b.bio), () => undefined);
  }, []);

  const saveName = (e: FormEvent) => {
    e.preventDefault();
    api.updateProfile(name).then(
      (m) => {
        onChange(m);
        setSaved("Name saved.");
      },
      (err: unknown) => setError(message(err)),
    );
  };
  const saveBio = (e: FormEvent) => {
    e.preventDefault();
    api.setBio(bio).then(
      () => setSaved("Bio saved."),
      (err: unknown) => setError(message(err)),
    );
  };

  return (
    <section className="card">
      <h2>{me.name}</h2>
      <p className="meta">{me.email}</p>
      <ul>
        {me.memberships.map((m) => (
          <li key={m.org}>
            {m.name}: {m.role}
          </li>
        ))}
      </ul>
      <form onSubmit={saveName}>
        <label>
          Name <input value={name} onChange={(e) => setName(e.target.value)} required maxLength={100} />
        </label>
        <button type="submit">Save</button>
      </form>
      {me.memberships.some((m) => m.role === "speaker") && (
        <form onSubmit={saveBio}>
          <label>
            Speaker bio, shown on the event pages
            <textarea value={bio} onChange={(e) => setBio(e.target.value)} rows={4} maxLength={2000} />
          </label>
          <button type="submit">Save bio</button>
        </form>
      )}
      {saved && <p className="note">{saved}</p>}
      <h3>API token</h3>
      <p>A token lets scripts use the API as you for 30 days. It is shown only once.</p>
      <button type="button" onClick={() => api.createToken().then((t) => setToken(t.token), (e: unknown) => setError(message(e)))}>
        Create a token
      </button>
      {token && <code className="code">{token}</code>}
      {error && <p className="error">{error}</p>}
    </section>
  );
}
