import { useEffect, useState, type FormEvent } from "react";
import { api, message, when, type AdminUser, type AuditEntry } from "./api";

export function Admin() {
  const [users, setUsers] = useState<AdminUser[]>([]);
  const [audit, setAudit] = useState<AuditEntry[]>([]);
  const [error, setError] = useState("");
  const [backup, setBackup] = useState<File | null>(null);
  const [note, setNote] = useState("");

  const restore = (e: FormEvent) => {
    e.preventDefault();
    if (!backup) return;
    api.restoreAdminBackup(backup).then(
      (r) => setNote(`Restored ${r.restored}, skipped ${r.skipped}.`),
      (err: unknown) => setNote(message(err)),
    );
  };

  useEffect(() => {
    api.adminUsers().then(setUsers, (e: unknown) => setError(message(e)));
    api.adminAudit().then(setAudit, (e: unknown) => setError(message(e)));
  }, []);

  return (
    <section>
      {error && <p className="error">{error}</p>}
      <div className="card">
        <h2>Users</h2>
        <table>
          <thead>
            <tr>
              <th>ID</th>
              <th>Name</th>
              <th>E-mail</th>
              <th>Admin</th>
            </tr>
          </thead>
          <tbody>
            {users.map((u) => (
              <tr key={u.id}>
                <td>{u.id}</td>
                <td>{u.name}</td>
                <td>{u.email}</td>
                <td>{u.platformAdmin ? "yes" : ""}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <div className="card">
        <h2>Platform backup</h2>
        <p className="row">
          <a href={api.adminBackupURL} download>
            Download a backup of all organizations and accounts
          </a>
        </p>
        <form className="row" onSubmit={restore}>
          <input type="file" onChange={(e) => setBackup(e.target.files?.[0] ?? null)} required />
          <button type="submit">Restore</button>
        </form>
        {note && <p className="note">{note}</p>}
      </div>
      <div className="card">
        <h2>Audit log</h2>
        <table>
          <thead>
            <tr>
              <th>When</th>
              <th>Action</th>
              <th>Actor</th>
              <th>Org</th>
              <th>Detail</th>
            </tr>
          </thead>
          <tbody>
            {audit.map((a) => (
              <tr key={a.id}>
                <td>{when(a.at)}</td>
                <td>{a.action}</td>
                <td>{a.actorId ?? ""}</td>
                <td>{a.orgId ?? ""}</td>
                <td>
                  <code>{JSON.stringify(a.detail)}</code>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}
