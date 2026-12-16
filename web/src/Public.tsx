import { useEffect, useState, type FormEvent } from "react";
import { api, message, money, when, type Me, type PublicEvent, type Speaker } from "./api";
import { SpeakerBio } from "./SpeakerBio";

export function PublicEvents() {
  const [events, setEvents] = useState<PublicEvent[] | null>(null);
  const [error, setError] = useState("");

  useEffect(() => {
    api.publicEvents().then(setEvents, (e: unknown) => setError(message(e)));
  }, []);

  if (error) return <p className="error">{error}</p>;
  if (!events) return null;
  return (
    <section>
      <h2>Upcoming events</h2>
      <ul className="events">
        {events.map((e) => (
          <li key={e.id} className="card">
            <a href={`#/events/${e.id}`} className="event-title">
              {e.title}
            </a>
            <span className="meta">
              {e.orgName} · {when(e.startsAt)} · {e.venue}
            </span>
            <span className="meta">
              {money(e.priceCents)} · {e.seatsLeft > 0 ? `${e.seatsLeft} seats left` : "sold out"} ·{" "}
              <a href={`/e/${encodeURIComponent(e.org)}/${encodeURIComponent(e.slug)}`}>public page</a>
            </span>
          </li>
        ))}
      </ul>
    </section>
  );
}

export function EventDetail({ id, me }: { id: number; me: Me | null }) {
  const [event, setEvent] = useState<PublicEvent | null>(null);
  const [holder, setHolder] = useState(me?.name ?? "");
  const [coupon, setCoupon] = useState("");
  const [result, setResult] = useState("");
  const [speakers, setSpeakers] = useState<Speaker[]>([]);

  useEffect(() => {
    api.publicEvents().then((list) => setEvent(list.find((e) => e.id === id) ?? null));
    api.speakers(id).then(setSpeakers, () => setSpeakers([]));
  }, [id]);

  const buy = (e: FormEvent) => {
    e.preventDefault();
    api.buy(id, holder, coupon).then(
      (t) => {
        setResult(t.status === "paid" ? "Your ticket is ready." : "Your ticket is reserved; pay for it under My tickets.");
      },
      (err: unknown) => setResult(message(err)),
    );
  };

  if (!event) return <p className="card">Event not found.</p>;
  return (
    <section className="card">
      <h2>{event.title}</h2>
      <p className="meta">
        {event.orgName} · {when(event.startsAt)} · {event.venue} · {money(event.priceCents)}
      </p>
      <p>
        <a href={`/e/${encodeURIComponent(event.org)}/${encodeURIComponent(event.slug)}`}>Read the description</a>
      </p>
      {!me ? (
        <p>
          <a href="#/signin">Sign in</a> to get a ticket.
        </p>
      ) : event.seatsLeft <= 0 ? (
        <p>Sold out.</p>
      ) : (
        <form onSubmit={buy}>
          <label>
            Name on the ticket <input value={holder} onChange={(e) => setHolder(e.target.value)} required />
          </label>
          {event.priceCents > 0 && (
            <label>
              Coupon code <input value={coupon} onChange={(e) => setCoupon(e.target.value)} />
            </label>
          )}
          <button type="submit">Get a ticket</button>
        </form>
      )}
      {result && <p className="note">{result}</p>}
      {speakers.length > 0 && (
        <>
          <h3>Speakers</h3>
          {speakers.map((s) => (
            <div key={s.name} className="speaker">
              <strong>{s.name}</strong>
              <SpeakerBio bio={s.bio} />
            </div>
          ))}
        </>
      )}
    </section>
  );
}
