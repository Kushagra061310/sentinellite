import { useCallback, useEffect, useState } from "react";

const time = (t) => new Date(t).toLocaleString();

export default function Approvals({ api, token, onChange }) {
  const [items, setItems] = useState(null);
  const [log, setLog] = useState([]);
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    try {
      const [a, b] = await Promise.all([api("/api/approvals?limit=200"), api("/api/audit?limit=50")]);
      setItems(a.approvals);
      setLog(b.entries);
    } catch (e) {
      setMessage(e.message);
    }
  }, []);

  useEffect(() => { load(); }, [load]);

  async function act(path, body, done) {
    setBusy(true);
    setMessage("");
    try {
      await api(path, { method: "POST", body: body && JSON.stringify(body) });
      setMessage(done);
    } catch (e) {
      setMessage(e.message);
    }
    await load();
    await onChange();
    setBusy(false);
  }

  if (!items) return <p>{message || "Loading approvals..."}</p>;
  const pending = items.filter((i) => i.decision === "pending");
  const decided = items.filter((i) => i.decision !== "pending");
  const decide = (i, decision) =>
    act(`/api/approvals/${i.id}/decide`, { decision }, `Alert #${i.alert_id} ${decision}.`);

  return (
    <>
      <p role="status">{busy ? "Working..." : message}</p>
      {!token && <p>Log in to approve, reject or roll back.</p>}

      <h2>Waiting for a decision ({pending.length})</h2>
      <div className="scroll"><table>
        <thead><tr><th>Alert</th><th>Level</th><th>Proposed action</th><th>Decision</th></tr></thead>
        <tbody>
          {pending.map((i) => (
            <tr key={i.id} className={i.alert.level}>
              <td>#{i.alert_id}</td><td>{i.alert.level}</td><td>{i.proposed_action}</td>
              <td>
                <button disabled={!token || busy} onClick={() => decide(i, "approved")}>Approve</button>{" "}
                <button disabled={!token || busy} onClick={() => decide(i, "rejected")}>Reject</button>
              </td>
            </tr>
          ))}
        </tbody>
      </table></div>

      <h2>Decided ({decided.length})</h2>
      <div className="scroll"><table>
        <thead><tr><th>Alert</th><th>Level</th><th>Outcome</th><th>Undo</th></tr></thead>
        <tbody>
          {decided.map((i) => (
            <tr key={i.id} className={i.alert.level}>
              <td>#{i.alert_id}</td><td>{i.alert.level}</td>
              <td className="wrap">{i.action_result || "Rejected, nothing done."}</td>
              <td>
                {i.decision === "approved" && !i.rolled_back && (
                  <button disabled={!token || busy}
                    onClick={() => act(`/api/approvals/${i.id}/rollback`, null, `Alert #${i.alert_id} rolled back.`)}>
                    Roll back
                  </button>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table></div>

      <h2>Audit log (newest 50)</h2>
      <div className="scroll"><table>
        <thead><tr><th>Time</th><th>Event</th><th>Alert</th><th>Actor</th></tr></thead>
        <tbody>
          {log.map((e) => (
            <tr key={e.id}>
              <td>{time(e.ts)}</td><td>{e.event.replaceAll("_", " ")}{e.detail?.decision ? `: ${e.detail.decision}` : ""}</td>
              <td>{e.alert_id ? `#${e.alert_id}` : ""}</td><td>{e.actor}</td>
            </tr>
          ))}
        </tbody>
      </table></div>
    </>
  );
}