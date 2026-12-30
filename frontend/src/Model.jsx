import { useEffect, useState } from "react";

const pct = (x) => `${(x * 100).toFixed(1)}%`;
const num = (x) => x.toLocaleString("en-US");

function Table({ head, rows }) {
  return (
    <div className="scroll"><table className="plain">
      <thead><tr>{head.map((h) => <th key={h}>{h}</th>)}</tr></thead>
      <tbody>
        {rows.map((r) => <tr key={r[0]}>{r.map((c, i) => <td key={i}>{c}</td>)}</tr>)}
      </tbody>
    </table></div>
  );
}

export default function Model({ api }) {
  const [data, setData] = useState(null);
  const [error, setError] = useState("");

  useEffect(() => {
    api("/api/model").then(setData).catch((e) => setError(e.message));
  }, []);

  if (!data) return <p>{error || "Loading model results..."}</p>;
  const ev = data.evaluation;
  if (!ev) return <p>No evaluation results are available on the server.</p>;

  const [forest, z] = ev.final_days;
  const attacks = forest.TP + forest.FN;
  const total = attacks + forest.FP + forest.TN;
  const metrics = [
    ["Precision", "precision"], ["Recall", "recall"], ["False positive rate", "fpr"],
    ["F1", "f1"], ["ROC-AUC", "roc_auc"], ["PR-AUC", "pr_auc"],
  ];

  return (
    <>
      <h2>Final test: Thursday and Friday</h2>
      <p>
        {num(total)} flows, {num(attacks)} of them attacks. At the fixed alert threshold, the simple
        Z-score baseline did better than the Isolation Forest (F1 {z.f1.toFixed(3)} against{" "}
        {forest.f1.toFixed(3)}). The Isolation Forest ranked flows better (ROC-AUC{" "}
        {forest.roc_auc.toFixed(3)} against {z.roc_auc.toFixed(3)}). A random ranking would score
        a PR-AUC of about {(attacks / total).toFixed(3)}.
      </p>
      <Table head={["Measure", "Isolation Forest", "Z-score baseline"]}
        rows={metrics.map(([name, key]) => [name, forest[key].toFixed(3), z[key].toFixed(3)])} />

      <h2>Share of flows flagged, by label (Thursday and Friday)</h2>
      <p>For BENIGN this is the false positive rate. For attacks it is the detection rate.</p>
      <Table head={["Label", "Flows", "Isolation Forest", "Z-score baseline"]}
        rows={ev.final_per_label.map((r) => [
          r.Label + (r.rows < 100 ? " (too few to judge)" : ""),
          num(r.rows), pct(r["IForest log"]), pct(r["Z-score raw"]),
        ])} />

      <h2>False positive rate by day</h2>
      <Table head={["Day", "Isolation Forest", "Z-score baseline"]}
        rows={ev.final_benign_fpr_by_day.map((r) => [r.Day, pct(r["IForest log"]), pct(r["Z-score raw"])])} />

      <h2>What the severity levels contained</h2>
      <p>
        Tuesday to Friday. This includes the days used to choose the model, so it is a description,
        not a test result. Levels measure rarity, not risk.
      </p>
      <Table head={["Level", "Flows", "Attacks", "Attack share"]}
        rows={ev.severity_bands_test_days.map((r) => [r.band, num(r.rows), num(r.attacks), pct(r.attack_share)])} />
    </>
  );
}