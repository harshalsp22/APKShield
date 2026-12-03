"use client";
import dynamic from "next/dynamic";
import { useEffect, useRef, useState } from "react";

const ForceGraph2D = dynamic(() => import("react-force-graph-2d"), { ssr: false });
const API = process.env.NEXT_PUBLIC_API || "http://localhost:8000";
const WS_URL = API.replace(/^http/, "ws") + "/ws/stream";

export default function BankCommandCenterPage() {
  const [metrics, setMetrics] = useState<any>(null);
  const [decisions, setDecisions] = useState<any[]>([]);
  const [reviewQueue, setReviewQueue] = useState<any[]>([]);
  const [selectedDec, setSelectedDec] = useState<any>(null);
  const [graph, setGraph] = useState<any>({ nodes: [], links: [], rings: [], stats: {} });
  const [benchmark, setBenchmark] = useState<any>(null);
  const [attackResult, setAttackResult] = useState<any>(null);
  const [fedHistory, setFedHistory] = useState<any>(null);
  const [auditLogs, setAuditLogs] = useState<any>({ audit_logs: [], consents: [] });
  const [wsConnected, setWsConnected] = useState(false);
  const [activeTab, setActiveTab] = useState<"ops" | "labs" | "federated" | "audit">("ops");
  const [busy, setBusy] = useState(false);

  // Module Labs inputs (O5 Deepfake & O6 Loan)
  const [simSwapHours, setSimSwapHours] = useState("2");
  const [voiceSpoof, setVoiceSpoof] = useState("0.85");
  const [liveness, setLiveness] = useState("0.35");
  const [deepfakeRes, setDeepfakeRes] = useState<any>(null);
  const [loanGeoKm, setLoanGeoKm] = useState("45");
  const [loanRes, setLoanRes] = useState<any>(null);

  const wsRef = useRef<WebSocket | null>(null);

  async function refreshAll() {
    try {
      const [m, d, g, f, a] = await Promise.all([
        fetch(`${API}/v1/stream/metrics`).then((r) => r.json()),
        fetch(`${API}/v1/stream/decisions?limit=25`).then((r) => r.json()),
        fetch(`${API}/v1/graph/mule`).then((r) => r.json()),
        fetch(`${API}/v1/federated/history`).then((r) => r.json()),
        fetch(`${API}/v1/audit/logs?limit=25`).then((r) => r.json()),
      ]);
      setMetrics(m);
      setDecisions(d.decisions || []);
      setReviewQueue(d.review_queue || []);
      setGraph(g);
      setFedHistory(f);
      setAuditLogs(a);
    } catch {
      // Backend might be starting
    }
  }

  useEffect(() => {
    refreshAll();
    const timer = setInterval(refreshAll, 2500);
    try {
      const ws = new WebSocket(WS_URL);
      wsRef.current = ws;
      ws.onopen = () => setWsConnected(true);
      ws.onclose = () => setWsConnected(false);
      ws.onmessage = (ev) => {
        try {
          const msg = JSON.parse(ev.data);
          if (msg.topic === "decisions" && msg.payload) {
            setDecisions((prev) => [msg.payload, ...prev].slice(0, 30));
          }
        } catch {
          // ignore
        }
      };
    } catch {
      // fallback to polling
    }
    return () => {
      clearInterval(timer);
      wsRef.current?.close();
    };
  }, []);

  async function toggleSimulator(start: boolean, novel = false) {
    setBusy(true);
    try {
      await fetch(`${API}/v1/demo/simulator/${start ? `start?eps=50&novel_pattern=${novel}` : "stop"}`, { method: "POST" });
      await refreshAll();
    } finally {
      setBusy(false);
    }
  }

  async function runAttackChain() {
    setBusy(true);
    try {
      const r = await fetch(`${API}/v1/demo/attack-chain?lang=kn`, { method: "POST" });
      const data = await r.json();
      setAttackResult(data);
      setSelectedDec(data.chain_steps?.[3]?.decision || null);
      await refreshAll();
    } finally {
      setBusy(false);
    }
  }

  async function runBenchmark() {
    setBusy(true);
    try {
      const r = await fetch(`${API}/v1/demo/benchmark`, { method: "POST" });
      setBenchmark(await r.json());
      await refreshAll();
    } finally {
      setBusy(false);
    }
  }

  async function submitReview(traceId: string, label: number) {
    await fetch(`${API}/v1/review/${traceId}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ label, analyst_id: "fraud-ops-lead" }),
    });
    await refreshAll();
  }

  async function runFederatedRound() {
    setBusy(true);
    try {
      await fetch(`${API}/v1/federated/round`, { method: "POST" });
      await refreshAll();
    } finally {
      setBusy(false);
    }
  }

  async function testDeepfake() {
    const fd = new FormData();
    fd.append("account_id", "onboard-demo-7");
    fd.append("device_id", "farm-dev-7");
    fd.append("sim_swap_hours", simSwapHours);
    fd.append("voice_spoof_score", voiceSpoof);
    fd.append("liveness_score", liveness);
    fd.append("device_account_reuse", "5");
    const r = await fetch(`${API}/v1/forensics/deepfake`, { method: "POST", body: fd });
    setDeepfakeRes(await r.json());
  }

  async function testLoanTamper() {
    const dist = Number(loanGeoKm) || 0;
    const r = await fetch(`${API}/v1/forensics/loan`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        applicant_id: "msme-loan-91",
        device_id: "agent-dev-9",
        statement_rows: [
          { credit: 0, debit: 0, balance: 25000 },
          { credit: 120000, debit: 0, balance: 295000 },
        ],
        duplicate_applicant_count: 3,
        claimed_lat: 12.9716,
        claimed_lon: 77.5946,
        field_lat: 12.9716 + dist / 111.0,
        field_lon: 77.5946,
        selfie_liveness: 0.4,
      }),
    });
    setLoanRes(await r.json());
  }

  const p95 = metrics?.scorer?.latency_ms?.p95 ?? 0;
  const p50 = metrics?.scorer?.latency_ms?.p50 ?? 0;
  const eps = metrics?.stream?.events_per_sec_2s ?? 0;
  const driftDetected = metrics?.drift?.drift_detected;

  const badge = (action: string) =>
    action === "hold"
      ? "bg-rose-500/20 text-rose-300 ring-1 ring-rose-500/40"
      : action === "step_up"
      ? "bg-amber-500/20 text-amber-300 ring-1 ring-amber-500/40"
      : "bg-emerald-500/20 text-emerald-300 ring-1 ring-emerald-500/40";

  return (
    <main className="mx-auto max-w-7xl space-y-5 px-4 py-5">
      {/* KPI Telemetry Strip */}
      <div className="grid grid-cols-2 gap-3 md:grid-cols-5">
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-3.5">
          <div className="text-[11px] uppercase text-slate-400">Stream Throughput</div>
          <div className="mt-1 flex items-baseline gap-2">
            <span className="text-2xl font-bold text-cyan-300">{eps}</span>
            <span className="text-xs text-slate-400">events/s</span>
          </div>
          <div className="mt-1 text-[11px] text-slate-500">
            {wsConnected ? "● Live WebSocket" : "○ Polling"} • {metrics?.stream?.backend || "stream"}
          </div>
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-3.5">
          <div className="text-[11px] uppercase text-slate-400">Latency p50 / p95</div>
          <div className="mt-1 flex items-baseline gap-2">
            <span className="text-2xl font-bold text-emerald-300">{p50}</span>
            <span className="text-sm font-semibold text-slate-300">/ {p95} ms</span>
          </div>
          <div className="mt-1 text-[11px] text-emerald-400">
            {p95 < 200 ? "✓ Within <200 ms SLA" : "⚠ Over 200 ms budget"}
          </div>
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-3.5">
          <div className="text-[11px] uppercase text-slate-400">Active Mule Rings</div>
          <div className="mt-1 text-2xl font-bold text-rose-300">{graph?.stats?.active_rings ?? 0}</div>
          <div className="mt-1 text-[11px] text-slate-400">
            Risky devices joined: {metrics?.feature_store?.risky_devices ?? 0}
          </div>
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-3.5">
          <div className="text-[11px] uppercase text-slate-400">ADWIN Drift Monitor</div>
          <div className={`mt-1 text-lg font-bold ${driftDetected ? "text-amber-300" : "text-emerald-300"}`}>
            {driftDetected ? "DRIFT ALERT" : "STABLE"}
          </div>
          <div className="mt-1 text-[11px] text-slate-400">Model: {metrics?.scorer?.model_version || "v1.0"}</div>
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-3.5">
          <div className="text-[11px] uppercase text-slate-400">Review Queue</div>
          <div className="mt-1 text-2xl font-bold text-amber-300">{reviewQueue.length}</div>
          <div className="mt-1 text-[11px] text-slate-400">Total scored: {metrics?.scorer?.total_scored ?? 0}</div>
        </div>
      </div>

      {/* Demo Controls Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-slate-800 bg-slate-900/60 p-4">
        <div className="flex flex-wrap gap-2">
          <button
            onClick={() => toggleSimulator(!metrics?.simulator_running, false)}
            disabled={busy}
            className={`rounded-lg px-3.5 py-2 text-xs font-bold transition ${
              metrics?.simulator_running
                ? "bg-rose-500 text-white hover:bg-rose-400"
                : "bg-emerald-500 text-slate-950 hover:bg-emerald-400"
            }`}
          >
            {metrics?.simulator_running ? "■ Stop 50 ev/s Stream" : "▶ Start 50 ev/s Live Stream"}
          </button>
          <button
            onClick={runAttackChain}
            disabled={busy}
            className="rounded-lg bg-amber-500/20 px-3.5 py-2 text-xs font-bold text-amber-200 ring-1 ring-amber-500/40 hover:bg-amber-500/30"
          >
            ⚡ Simulate Full Attack Chain (APK → SIM → Mule)
          </button>
          <button
            onClick={runBenchmark}
            disabled={busy}
            className="rounded-lg bg-cyan-500/20 px-3.5 py-2 text-xs font-bold text-cyan-200 ring-1 ring-cyan-500/40 hover:bg-cyan-500/30"
          >
            📊 Run Drift &amp; Demo Proof Benchmark
          </button>
        </div>

        <div className="flex gap-1.5 text-xs">
          {[
            ["ops", "Live Ops & Graph"],
            ["labs", "Deepfake & Loan Labs"],
            ["federated", "Federated DP & Intel"],
            ["audit", "DPDP Consent & Audit"],
          ].map(([k, lbl]) => (
            <button
              key={k}
              onClick={() => setActiveTab(k as any)}
              className={`rounded-lg px-3 py-1.5 font-semibold ${
                activeTab === k ? "bg-slate-700 text-white" : "text-slate-400 hover:bg-slate-800"
              }`}
            >
              {lbl}
            </button>
          ))}
        </div>
      </div>

      {/* Attack Chain & Benchmark Results Banner */}
      {attackResult && (
        <div className="rounded-xl border border-amber-500/40 bg-amber-950/25 p-4 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <strong className="text-sm text-amber-200">
              Attack Chain Held in {attackResult.latency_ms} ms • Trace {attackResult.trace_id}
            </strong>
            <span className="rounded bg-rose-500/30 px-2 py-0.5 font-bold text-rose-200">{attackResult.action.toUpperCase()}</span>
          </div>
          <p className="mt-1 text-slate-200">{attackResult.explanation?.headline} — {attackResult.explanation?.action}</p>
        </div>
      )}

      {benchmark && (
        <div className="grid gap-3 rounded-xl border border-cyan-500/40 bg-cyan-950/20 p-4 md:grid-cols-3">
          {[
            ["1. Baseline Stream", benchmark.baseline],
            ["2. Novel Fraud Pattern (Drift)", benchmark.during_injected_drift],
            ["3. After ADWIN Retrain", benchmark.after_adaptation],
          ].map(([title, s]: any) => (
            <div key={title} className="rounded-lg border border-slate-800 bg-slate-950/70 p-3 text-xs">
              <div className="font-bold text-cyan-300">{title}</div>
              <div className="mt-1.5 grid grid-cols-2 gap-1 text-slate-300">
                <span>Precision: <strong>{s.precision}</strong></span>
                <span>Recall: <strong className="text-white">{s.recall}</strong></span>
                <span>p50 / p95: <strong>{s.p50_ms}/{s.p95_ms} ms</strong></span>
                <span>Rate: <strong>{s.throughput_eps} ev/s</strong></span>
              </div>
            </div>
          ))}
        </div>
      )}

      {/* TAB 1: LIVE OPS, SHAP & MULE GRAPH */}
      {activeTab === "ops" && (
        <div className="grid gap-5 lg:grid-cols-12">
          {/* Live Decision Feed */}
          <div className="space-y-3 rounded-2xl border border-slate-800 bg-slate-900/60 p-4 lg:col-span-5">
            <div className="flex items-center justify-between">
              <h2 className="text-sm font-bold uppercase tracking-wider text-slate-300">Real-Time Decision Stream</h2>
              <span className="text-[11px] text-slate-400">Click row for SHAP</span>
            </div>
            <div className="max-h-[430px] space-y-2 overflow-y-auto pr-1">
              {decisions.length === 0 ? (
                <p className="py-10 text-center text-xs text-slate-500">
                  Start the 50 ev/s stream or simulate an attack chain to view live decisions.
                </p>
              ) : (
                decisions.map((d: any, i: number) => (
                  <div
                    key={`${d.trace_id}-${i}`}
                    onClick={() => setSelectedDec(d)}
                    className={`cursor-pointer rounded-xl border p-3 transition ${
                      selectedDec?.trace_id === d.trace_id
                        ? "border-cyan-500/60 bg-slate-800/80"
                        : "border-slate-800 bg-slate-950/60 hover:border-slate-700"
                    }`}
                  >
                    <div className="flex items-center justify-between text-xs">
                      <span className="font-mono text-slate-300">
                        {d.trace_id} • {d.event_type.toUpperCase()}
                      </span>
                      <span className={`rounded-full px-2 py-0.5 text-[10px] font-bold uppercase ${badge(d.action)}`}>
                        {d.action} ({d.risk_score})
                      </span>
                    </div>
                    <div className="mt-1 flex items-center justify-between text-[11px] text-slate-400">
                      <span>{d.explanation?.headline || "Scored"}</span>
                      <span className="font-mono">{d.latency_ms ?? "-"} ms</span>
                    </div>
                  </div>
                ))
              )}
            </div>
          </div>

          {/* Interactive Malware-to-Mule Graph */}
          <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-4 lg:col-span-7">
            <div className="mb-2 flex items-center justify-between">
              <h2 className="text-sm font-bold uppercase tracking-wider text-slate-300">
                Sliding-Window Malware → Device → Mule Ring Graph
              </h2>
              <span className="text-[11px] text-slate-400">
                {graph.nodes?.length || 0} nodes • {graph.links?.length || 0} edges
              </span>
            </div>
            <div className="h-[320px] overflow-hidden rounded-xl border border-slate-800 bg-slate-950">
              {graph.nodes?.length > 0 ? (
                <ForceGraph2D
                  graphData={{ nodes: graph.nodes, links: graph.links }}
                  width={680}
                  height={320}
                  backgroundColor="#020617"
                  nodeLabel={(n: any) => `${n.type}: ${n.label} (mule:${n.mule_score || 0})`}
                  nodeColor={(n: any) =>
                    n.mule_score >= 70 || n.verdict === "malicious"
                      ? "#f43f5e"
                      : n.type === "device"
                      ? "#f59e0b"
                      : n.type === "domain" || n.type === "sample"
                      ? "#a855f7"
                      : "#22d3ee"
                  }
                  linkColor={() => "#334155"}
                  linkDirectionalArrowLength={3}
                  linkDirectionalArrowRelPos={1}
                />
              ) : (
                <div className="flex h-full items-center justify-center text-xs text-slate-500">
                  Graph populates automatically as scans and UPI transfers stream in.
                </div>
              )}
            </div>

            {/* SHAP Waterfall & Stage Latency Detail */}
            {selectedDec && (
              <div className="mt-3 rounded-xl border border-slate-800 bg-slate-950/80 p-3 text-xs">
                <div className="flex items-center justify-between">
                  <strong className="text-cyan-300">Explainability &amp; Latency Breakdown ({selectedDec.trace_id})</strong>
                  <span className="font-mono text-slate-400">{selectedDec.latency_ms} ms total</span>
                </div>
                {selectedDec.shap_reasons?.length > 0 ? (
                  <div className="mt-2 space-y-1">
                    {selectedDec.shap_reasons.map((s: any, idx: number) => (
                      <div key={idx} className="flex items-center gap-2">
                        <span className="w-40 truncate font-mono text-[11px] text-slate-300">{s.feature}</span>
                        <div className="h-2 flex-1 rounded bg-slate-800">
                          <div
                            className="h-2 rounded bg-rose-500"
                            style={{ width: `${Math.min(100, Math.abs(s.impact) * 45)}%` }}
                          />
                        </div>
                        <span className="w-14 text-right font-mono text-[11px] text-rose-300">+{s.impact}</span>
                      </div>
                    ))}
                  </div>
                ) : (
                  <p className="mt-1 text-slate-400">SHAP skipped on ALLOW to save synchronous latency budget.</p>
                )}
                {selectedDec.review_status === "pending" && (
                  <div className="mt-3 flex gap-2">
                    <button
                      onClick={() => submitReview(selectedDec.trace_id, 1)}
                      className="rounded bg-rose-500/20 px-2.5 py-1 font-semibold text-rose-200 ring-1 ring-rose-500/40"
                    >
                      Confirm Fraud (Push Indicator)
                    </button>
                    <button
                      onClick={() => submitReview(selectedDec.trace_id, 0)}
                      className="rounded bg-emerald-500/20 px-2.5 py-1 font-semibold text-emerald-200 ring-1 ring-emerald-500/40"
                    >
                      Mark False Positive
                    </button>
                  </div>
                )}
              </div>
            )}
          </div>
        </div>
      )}

      {/* TAB 2: DEEPFAKE & LOAN LABS */}
      {activeTab === "labs" && (
        <div className="grid gap-5 md:grid-cols-2">
          <div className="space-y-3 rounded-2xl border border-slate-800 bg-slate-900/60 p-5">
            <h2 className="text-base font-bold text-white">Deepfake Voice-Clone, Liveness &amp; SIM-Swap Lab (O5)</h2>
            <div className="grid grid-cols-3 gap-2 text-xs">
              <div>
                <label className="text-slate-400">SIM Swap (hrs ago)</label>
                <input
                  value={simSwapHours}
                  onChange={(e) => setSimSwapHours(e.target.value)}
                  className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-2 py-1.5 text-white"
                />
              </div>
              <div>
                <label className="text-slate-400">Voice Spoof (0-1)</label>
                <input
                  value={voiceSpoof}
                  onChange={(e) => setVoiceSpoof(e.target.value)}
                  className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-2 py-1.5 text-white"
                />
              </div>
              <div>
                <label className="text-slate-400">Liveness (0-1)</label>
                <input
                  value={liveness}
                  onChange={(e) => setLiveness(e.target.value)}
                  className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-2 py-1.5 text-white"
                />
              </div>
            </div>
            <button onClick={testDeepfake} className="rounded-lg bg-cyan-500 px-4 py-2 text-xs font-bold text-slate-950">
              Run Onboarding &amp; Deepfake Check
            </button>
            {deepfakeRes && (
              <pre className="rounded-lg bg-slate-950 p-3 text-xs text-slate-200">{JSON.stringify(deepfakeRes, null, 2)}</pre>
            )}
          </div>

          <div className="space-y-3 rounded-2xl border border-slate-800 bg-slate-900/60 p-5">
            <h2 className="text-base font-bold text-white">NBFC / MSME Loan Statement &amp; Field Geo Check (O6)</h2>
            <div className="text-xs">
              <label className="text-slate-400">Field Agent GPS Drift from Shop (km)</label>
              <input
                value={loanGeoKm}
                onChange={(e) => setLoanGeoKm(e.target.value)}
                className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-2 py-1.5 text-white"
              />
            </div>
            <button onClick={testLoanTamper} className="rounded-lg bg-amber-500 px-4 py-2 text-xs font-bold text-slate-950">
              Run Statement Math &amp; Geo-Fence Check
            </button>
            {loanRes && (
              <pre className="rounded-lg bg-slate-950 p-3 text-xs text-slate-200">{JSON.stringify(loanRes, null, 2)}</pre>
            )}
          </div>
        </div>
      )}

      {/* TAB 3: FEDERATED LEARNING (DP) & BANK INTEL */}
      {activeTab === "federated" && (
        <div className="space-y-4 rounded-2xl border border-slate-800 bg-slate-900/60 p-5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="text-base font-bold text-white">Federated Learning with Differential Privacy (3 Mock Bank Nodes)</h2>
              <p className="text-xs text-slate-400">
                Raw customer data never leaves bank silos; only L2-clipped, Gaussian-DP-noised weight updates are aggregated.
              </p>
            </div>
            <button
              onClick={runFederatedRound}
              disabled={busy}
              className="rounded-lg bg-emerald-500 px-4 py-2 text-xs font-bold text-slate-950 hover:bg-emerald-400"
            >
              + Run DP FedAvg Round
            </button>
          </div>
          <div className="text-xs text-cyan-300">
            Cumulative Privacy Budget Spent: <strong>ε = {fedHistory?.epsilon_total ?? 0}</strong> (δ = 1e-5)
          </div>
          <div className="grid gap-3 md:grid-cols-3">
            {(fedHistory?.rounds || []).slice(-3).map((r: any) => (
              <div key={r.round_num} className="rounded-xl border border-slate-800 bg-slate-950 p-3 text-xs">
                <div className="font-bold text-white">Round #{r.round_num}</div>
                <div className="mt-1 text-slate-300">
                  Precision: <strong>{r.metrics.precision}</strong> • Recall: <strong>{r.metrics.recall}</strong> • F1:{" "}
                  <strong>{r.metrics.f1}</strong>
                </div>
                <div className="mt-1 text-[11px] text-emerald-400">ε round: {r.epsilon_round} | Raw data shared: false</div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* TAB 4: DPDP CONSENT & AUDIT LOGS */}
      {activeTab === "audit" && (
        <div className="grid gap-5 md:grid-cols-2">
          <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-4">
            <h2 className="mb-2 text-sm font-bold text-white">DPDP Consent Ledger</h2>
            <div className="max-h-72 space-y-1.5 overflow-y-auto text-xs">
              {(auditLogs.consents || []).map((c: any) => (
                <div key={c.id} className="rounded border border-slate-800 bg-slate-950 p-2">
                  <span className="font-mono text-emerald-300">{c.purpose}</span> • Token {c.subject_token} •{" "}
                  {c.granted ? "GRANTED" : "REVOKED"}
                </div>
              ))}
            </div>
          </div>
          <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-4">
            <h2 className="mb-2 text-sm font-bold text-white">Immutable Decision &amp; Intel Audit Log</h2>
            <div className="max-h-72 space-y-1.5 overflow-y-auto text-xs">
              {(auditLogs.audit_logs || []).map((a: any) => (
                <div key={a.id} className="rounded border border-slate-800 bg-slate-950 p-2">
                  <span className="font-mono text-cyan-300">{a.action}</span> by {a.actor} ({a.trace_id || "system"})
                </div>
              ))}
            </div>
          </div>
        </div>
      )}
    </main>
  );
}
