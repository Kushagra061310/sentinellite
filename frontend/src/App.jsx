import { useCallback, useEffect, useState } from "react";
import Approvals from "./Approvals.jsx";
import Model from "./Model.jsx";

const API_URL = import.meta.env.VITE_API_URL || "http://localhost:8000";
const LEVELS = ["all", "critical", "high", "medium", "low"];

export default function App() {
  const [token, setToken] = useState(() => sessionStorage.getItem("token") || "");
  const [password, setPassword] = useState("");
  const [level, setLevel] = useState("all");
  const [data, setData] = useState(null);
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);
  const [selected, setSelected] = useState(null);
  const [view, setView] = useState("alerts");

  function logOut() {
    sessionStorage.removeItem("token");
    setToken("");
  }

  async function api(path, options = {}) {
    const headers = { "Content-Type": "application/json" };
    if (token) headers.Authorization = `Bearer ${token}`;
    const res = await fetch(API_URL + path, { ...options, headers });
    const body = await res.json().catch(() => ({}));
    if (res.status === 401 && path !== "/api/login") logOut();
    if (!res.ok) throw new Error(body.detail || `Request failed (${res.status})`);
    return body;
  }

  const load = useCallback(async () => {
    const filter = level === "all" ? "" : `&level=${level}`;
    try {
      const res = await fetch(`${API_URL}/api/alerts?limit=200${filter}`);
      if (!res.ok) throw new Error();
      setData(await res.json());
    } catch {
      setMessage("Could not load alerts. Check that the backend is running, then reload.");
    }
  }, [level]);

  useEffect(() => { load(); }, [load]);

  async function run(work) {
    setBusy(true);
    setMessage("");
    try {
      await work();
    } catch (e) {
      setMessage(e.message);
    }
    setBusy(false);
  }

  const open = (id) => run(async () => setSelected(await api(`/api/alerts/${id}`)));

  const explain = (id) => run(async () => {
    const res = await api(`/api/alerts/${id}/explain`, { method: "POST" });
    setSelected(res);
  });

  const logIn = (e) => {
    e.preventDefault();
    run(async () => {
      const res = await api("/api/login", { method: "POST", body: JSON.stringify({ password }) });
      sessionStorage.setItem("token", res.token);
      setToken(res.token);
      setPassword("");
    });
  };

  const replay = (path) => run(async () => {
    const res = await api(path, { method: "POST" });
    setMessage(res.already_present
      ? "Login-log alerts are already loaded."
      : `${res.alerts_created} alerts created.`);
    await load();
  });

  return (
    <main>
      <header>
        <h1>SentinelLite</h1>
        {token ? (
          <button onClick={logOut}>Log out</button>
        ) : (
          <form onSubmit={logIn}>
            <input type="password" aria-label="Admin password" placeholder="Admin password"
              value={password} onChange={(e) => setPassword(e.target.value)} required />
            <button disabled={busy}>Log in</button>
          </form>
        )}
      </header>

      <p className="note">
        Demonstration system. Network flows are replayed from a public dataset, login logs and
        IP addresses are simulated, and no real firewall is changed. Severity shows how rare a
        network flow is, not how dangerous.
      </p>

      <nav className="bar">
        <button aria-pressed={view === "alerts"} onClick={() => setView("alerts")}>Alerts</button>
        <button aria-pressed={view === "approvals"} onClick={() => { setSelected(null); setView("approvals"); }}>
          Approvals and audit
        </button>
        <button aria-pressed={view === "model"} onClick={() => { setSelected(null); setView("model"); }}>
          Model results
        </button>
      </nav>

      {view === "model" ? <Model api={api} /> : view === "approvals" ? <Approvals api={api} token={token} onChange={load} /> : (
      <>
      <div className="bar">
        <label>
          Level{" "}
          <select value={level} onChange={(e) => setLevel(e.target.value)}>
            {LEVELS.map((l) => <option key={l}>{l}</option>)}
          </select>
        </label>
        {token && (
          <>
            <button disabled={busy} onClick={() => replay("/api/replay?n=30")}>
              Replay 30 network flows
            </button>
            <button disabled={busy} onClick={() => replay("/api/logins/replay")}>
              Load login-log alerts
            </button>
          </>
        )}
      </div>

      <p role="status">{busy ? "Working..." : message}</p>

      {selected && (
        <section className="detail" aria-label="Alert details">
          <h2>Alert #{selected.id}: {selected.level}</h2>
          <p>
            {selected.source === "rule" ? "Matched a login rule." : `Flagged by the ML model, anomaly score ${selected.score}.`}
            {" "}Simulated source {selected.sim_src_ip}. Status: {selected.status.replaceAll("_", " ")}.
          </p>
          <p>{selected.explanation || "No explanation yet."}</p>
          {selected.explanation && (
            <p className="muted">
              Written by {selected.explanation_source === "llm" ? "Gemini from measured evidence; check it before relying on it" : "a fixed template"}.
            </p>
          )}
          {selected.true_label_demo_only && (
            <p className="muted">Dataset label, shown for the demo only and unknown to the detector: {selected.true_label_demo_only}</p>
          )}
          {token && selected.source !== "rule" && selected.explanation_source !== "llm" && (
            <button disabled={busy} onClick={() => explain(selected.id)}>Explain this alert</button>
          )}{" "}
          <button onClick={() => setSelected(null)}>Close</button>
        </section>
      )}

      {!data ? <p>Loading alerts...</p> : data.alerts.length === 0 ? (
        <p>No alerts at this level. Log in and replay traffic to create some.</p>
      ) : (
        <div className="scroll">
          <table>
            <caption>Newest {data.alerts.length} shown, {data.total} stored in total</caption>
            <thead>
              <tr><th>Alert</th><th>Level</th><th>Detected by</th><th>Simulated source</th><th>Status</th><th>Time</th></tr>
            </thead>
            <tbody>
              {data.alerts.map((a) => (
                <tr key={a.id} className={a.level}>
                  <td><button onClick={() => open(a.id)} aria-label={`Open alert ${a.id}`}>#{a.id}</button></td>
                  <td>{a.level}</td>
                  <td>{a.source === "rule" ? "Login rule" : "ML model"}</td>
                  <td>{a.sim_src_ip}</td>
                  <td>{a.status.replaceAll("_", " ")}</td>
                  <td>{new Date(a.created_at).toLocaleString()}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      </>
      )}
    </main>
  );
}