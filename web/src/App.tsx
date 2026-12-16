import { useEffect, useState, type FormEvent } from "react";
import { api, message, type Me } from "./api";
import { Admin } from "./Admin";
import { Org } from "./Org";
import { EventDetail, PublicEvents } from "./Public";
import { Account, Tickets } from "./Tickets";

/** useRoute returns the hash route split into segments, e.g. ["org", "breakpoint"]. */
function useRoute(): [string[], URLSearchParams] {
  const read = () => {
    const [path = "", query] = window.location.hash.replace(/^#\/?/, "").split("?");
    return [path.split("/").filter(Boolean).map(decodeURIComponent), new URLSearchParams(query ?? "")] as [
      string[],
      URLSearchParams,
    ];
  };
  const [route, setRoute] = useState(read);
  useEffect(() => {
    const on = () => setRoute(read());
    window.addEventListener("hashchange", on);
    return () => window.removeEventListener("hashchange", on);
  }, []);
  return route;
}

export function App() {
  const [me, setMe] = useState<Me | null | undefined>(undefined);
  const [[view, ...args], query] = useRoute();

  useEffect(() => {
    api.me().then(setMe, () => setMe(null));
  }, []);

  if (me === undefined) return null;

  let content;
  switch (view) {
    case undefined:
      content = <PublicEvents />;
      break;
    case "events":
      content = <EventDetail id={Number(args[0])} me={me} />;
      break;
    case "signin":
      content = me ? <Redirect to="#/" /> : <SignIn onSignedIn={setMe} />;
      break;
    case "reset":
      content = <Reset token={query.get("token") ?? ""} />;
      break;
    case "tickets":
      content = me ? <Tickets cancel={Number(query.get("cancel") ?? 0)} /> : <NeedSignIn />;
      break;
    case "account":
      content = me ? <Account me={me} onChange={setMe} /> : <NeedSignIn />;
      break;
    case "org": {
      const m = me?.memberships.find((x) => x.org === args[0]);
      content = m ? <Org membership={m} /> : <NeedSignIn />;
      break;
    }
    case "admin":
      content = me?.platformAdmin ? <Admin /> : <NeedSignIn />;
      break;
    default:
      content = <p className="card">Page not found.</p>;
  }

  return (
    <div className="page">
      <header>
        <a className="title" href="#/">
          Breakpoint Events
        </a>
        <nav>
          <a href="#/">Events</a>
          {me && <a href="#/tickets">My tickets</a>}
          {me?.memberships.map((m) => (
            <a key={m.org} href={`#/org/${encodeURIComponent(m.org)}`}>
              {m.name}
            </a>
          ))}
          {me?.platformAdmin && <a href="#/admin">Admin</a>}
        </nav>
        <span className="user">
          {me ? (
            <>
              <a href="#/account">{me.name}</a>{" "}
              <button type="button" onClick={() => void api.signOut().then(() => setMe(null))}>
                Sign out
              </button>
            </>
          ) : (
            <a href="#/signin">Sign in</a>
          )}
        </span>
      </header>
      <main>{content}</main>
      <footer>gobreakx · a training application</footer>
    </div>
  );
}

function Redirect({ to }: { to: string }) {
  useEffect(() => {
    window.location.hash = to;
  }, [to]);
  return null;
}

function NeedSignIn() {
  return (
    <p className="card">
      <a href="#/signin">Sign in</a> with an account that may open this page.
    </p>
  );
}

function SignIn({ onSignedIn }: { onSignedIn: (m: Me) => void }) {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [note, setNote] = useState("");

  const submit = (e: FormEvent) => {
    e.preventDefault();
    api.signIn(email, password).then(
      (m) => {
        onSignedIn(m);
        window.location.hash = "#/";
      },
      (err: unknown) => setError(message(err)),
    );
  };
  const forgot = () => {
    if (!email) {
      setError("Enter your e-mail address first.");
      return;
    }
    api.requestReset(email).then(
      () => setNote("If the address has an account, a reset link is on its way."),
      (err: unknown) => setError(message(err)),
    );
  };
  return (
    <form className="card narrow" onSubmit={submit}>
      <h2>Sign in</h2>
      <label>
        E-mail <input type="email" value={email} onChange={(e) => setEmail(e.target.value)} required />
      </label>
      <label>
        Password{" "}
        <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} required />
      </label>
      <div className="row">
        <button type="submit">Sign in</button>
        <button type="button" className="link" onClick={forgot}>
          Forgot password?
        </button>
      </div>
      <p>
        <a href="/auth/oidc/login">Sign in with single sign-on</a>
      </p>
      {error && <p className="error">{error}</p>}
      {note && <p className="note">{note}</p>}
    </form>
  );
}

function Reset({ token }: { token: string }) {
  const [password, setPassword] = useState("");
  const [state, setState] = useState("");

  const submit = (e: FormEvent) => {
    e.preventDefault();
    api.confirmReset(token, password).then(
      () => setState("done"),
      (err: unknown) => setState(message(err)),
    );
  };
  if (state === "done")
    return (
      <p className="card narrow">
        Your password is changed. <a href="#/signin">Sign in</a>
      </p>
    );
  return (
    <form className="card narrow" onSubmit={submit}>
      <h2>Choose a new password</h2>
      <label>
        New password (at least 10 characters){" "}
        <input type="password" minLength={10} value={password} onChange={(e) => setPassword(e.target.value)} required />
      </label>
      <button type="submit">Save</button>
      {state && <p className="error">{state}</p>}
    </form>
  );
}
