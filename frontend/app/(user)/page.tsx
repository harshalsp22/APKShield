"use client";
import { useState } from "react";

const API = process.env.NEXT_PUBLIC_API || "http://localhost:8000";

type Lang = "en" | "hi" | "kn";

const UI_COPY: Record<Lang, Record<string, string>> = {
  en: {
    hero: "Protect your phone, UPI & savings in seconds",
    sub: "On-device check first. Plain-language & voice verdicts in English, Hindi & Kannada.",
    tabScan: "APK / Link / Lure",
    tabUpi: "UPI / QR / Screenshot",
    tabMsme: "MSME Trust Badge",
    tabRescue: "5-Day RBI Rescue",
    consentLabel: "DPDP Consent: Share anonymous attacker hashes/domains only (never personal files or phone numbers)",
    listen: "Listen (Voice)",
    scanUrl: "Check Link / Message",
    scanUpi: "Verify UPI / Screenshot",
    genTrust: "Verify MSME Trust Score",
    genRescue: "Generate 1930 & Bank Pack",
    dlPdf: "Download Evidence PDF",
  },
  hi: {
    hero: "सेकंडों में अपने फ़ोन, UPI और बचत की सुरक्षा करें",
    sub: "पहले डिवाइस पर जाँच। हिंदी, कन्नड़ और अंग्रेज़ी में सरल और आवाज़ में जवाब।",
    tabScan: "APK / लिंक / संदेश",
    tabUpi: "UPI / QR / स्क्रीनशॉट",
    tabMsme: "MSME ट्रस्ट बैज",
    tabRescue: "5-दिन RBI रेस्क्यू",
    consentLabel: "DPDP सहमति: केवल अज्ञात हैकर हैश/डोमेन साझा करें (निजी फ़ाइलें या नंबर कभी नहीं)",
    listen: "आवाज़ में सुनें",
    scanUrl: "लिंक / संदेश जाँचें",
    scanUpi: "UPI / स्क्रीनशॉट जाँचें",
    genTrust: "MSME ट्रस्ट स्कोर बनाएँ",
    genRescue: "1930 और बैंक रिपोर्ट बनाएँ",
    dlPdf: "सबूत PDF डाउनलोड करें",
  },
  kn: {
    hero: "ಸೆಕೆಂಡುಗಳಲ್ಲಿ ನಿಮ್ಮ ಫೋನ್, UPI ಮತ್ತು ಹಣವನ್ನು ರಕ್ಷಿಸಿ",
    sub: "ಮೊದಲು ಫೋನ್‌ನಲ್ಲೇ ಪರಿಶೀಲನೆ. ಕನ್ನಡ, ಹಿಂದಿ ಮತ್ತು ಇಂಗ್ಲಿಷ್‌ನಲ್ಲಿ ಸರಳ ಮತ್ತು ಧ್ವನಿ ವಿವರಣೆ.",
    tabScan: "APK / ಲಿಂಕ್ / ಸಂದೇಶ",
    tabUpi: "UPI / QR / ಸ್ಕ್ರೀನ್‌ಶಾಟ್",
    tabMsme: "MSME ವಿಶ್ವಾಸ ಬ್ಯಾಡ್ಜ್",
    tabRescue: "5-ದಿನ RBI ರಕ್ಷಣೆ",
    consentLabel: "DPDP ಒಪ್ಪಿಗೆ: ಅನಾಮಧೇಯ ದಾಳಿಕೋರ ಹ್ಯಾಶ್ ಮಾತ್ರ ಹಂಚಿಕೊಳ್ಳಿ (ವೈಯಕ್ತಿಕ ಫೈಲ್‌ಗಳಿಲ್ಲ)",
    listen: "ಧ್ವನಿಯಲ್ಲಿ ಕೇಳಿ",
    scanUrl: "ಲಿಂಕ್ / ಸಂದೇಶ ಪರೀಕ್ಷಿಸಿ",
    scanUpi: "UPI / ಸ್ಕ್ರೀನ್‌ಶಾಟ್ ಪರೀಕ್ಷಿಸಿ",
    genTrust: "MSME ವಿಶ್ವಾಸ ಅಂಕ ಪಡೆಯಿರಿ",
    genRescue: "1930 ಮತ್ತು ಬ್ಯಾಂಕ್ ವರದಿ ತಯಾರಿಸಿ",
    dlPdf: "ಸಾಕ್ಷ್ಯ PDF ಡೌನ್‌ಲೋಡ್ ಮಾಡಿ",
  },
};

export default function CitizenShieldPage() {
  const [lang, setLang] = useState<Lang>("en");
  const [tab, setTab] = useState<"scan" | "upi" | "msme" | "rescue">("scan");
  const [consent, setConsent] = useState(false);
  const [deviceId, setDeviceId] = useState("citizen-phone-01");
  const [urlInput, setUrlInput] = useState("http://45.12.9.7/sbi-kyc-update.apk");
  const [lureText, setLureText] = useState("Urgent: Update your KYC within 24 hours or your SBI account will be blocked. Download .apk");
  const [onDeviceNote, setOnDeviceNote] = useState<string | null>(null);
  const [scanRes, setScanRes] = useState<any>(null);
  const [loading, setLoading] = useState(false);

  // UPI / Screenshot state
  const [upiUri, setUpiUri] = useState("upi://collect?pa=kyc-refund@fakehandle&pn=SBI%20Support&am=4999");
  const [expectedPayee, setExpectedPayee] = useState("Sri Lakshmi Kirana");
  const [claimedUtr, setClaimedUtr] = useState("412345678901");
  const [ssFile, setSsFile] = useState<File | null>(null);
  const [upiRes, setUpiRes] = useState<any>(null);

  // MSME Trust state
  const [msmeName, setMsmeName] = useState("Kaveri Agro & Kirana Traders");
  const [gstin, setGstin] = useState("29ABCDE1234F1Z5");
  const [udyam, setUdyam] = useState("UDYAM-KR-03-0012345");
  const [msmeConsent, setMsmeConsent] = useState(true);
  const [msmeRes, setMsmeRes] = useState<any>(null);

  // Rescue Mode state
  const [rescueUser, setRescueUser] = useState({
    name: "Ramesh Gowda",
    phone: "+91-98XXXXXX12",
    bank: "SBI",
    account_last4: "8841",
    amount_lost: "48500",
    txn_ids: "412398765432",
    suspect_vpa: "mule-cashout-99@ybl",
  });
  const [rescuePack, setRescuePack] = useState<any>(null);

  const t = UI_COPY[lang];

  function speakText(text: string) {
    if (typeof window === "undefined" || !("speechSynthesis" in window)) return;
    window.speechSynthesis.cancel();
    const u = new SpeechSynthesisUtterance(text);
    u.lang = { en: "en-IN", hi: "hi-IN", kn: "kn-IN" }[lang];
    window.speechSynthesis.speak(u);
  }

  function runClientOnDeviceCheck(filename: string) {
    const start = performance.now();
    const suspicious = /kyc|yono|sbi|hdfc|icici|reward|pmkisan|update|apk/i.test(filename);
    const ms = (performance.now() - start).toFixed(1);
    setOnDeviceNote(
      suspicious
        ? `On-device pre-check (${ms} ms): filename "${filename}" matches banking/KYC lure patterns — running deep manifest & sandbox check.`
        : `On-device pre-check (${ms} ms): running manifest & sandbox verification...`
    );
  }

  async function handleApkUpload(file: File) {
    setLoading(true);
    runClientOnDeviceCheck(file.name);
    try {
      const fd = new FormData();
      fd.append("kind", "apk");
      fd.append("lang", lang);
      fd.append("consent_share", String(consent));
      fd.append("device_id", deviceId);
      if (lureText.trim()) fd.append("text", lureText);
      fd.append("file", file);
      const r = await fetch(`${API}/scan`, { method: "POST", body: fd });
      setScanRes(await r.json());
    } finally {
      setLoading(false);
    }
  }

  async function handleOnDeviceSim(preset: "fake_bank" | "genuine") {
    setLoading(true);
    const start = performance.now();
    try {
      const payload =
        preset === "fake_bank"
          ? {
              package: "com.sbi.kyc.update.clone",
              label: "YONO SBI KYC",
              permissions: [
                "android.permission.READ_SMS",
                "android.permission.RECEIVE_SMS",
                "android.permission.BIND_ACCESSIBILITY_SERVICE",
                "android.permission.SYSTEM_ALERT_WINDOW",
              ],
              lure_text: lureText,
              device_id: deviceId,
              lang,
            }
          : {
              package: "com.sbi.lotusintouch",
              label: "YONO SBI",
              permissions: ["android.permission.INTERNET"],
              device_id: deviceId,
              lang,
            };
      const r = await fetch(`${API}/scan/on-device`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      const data = await r.json();
      setOnDeviceNote(`On-device verdict returned in ${(performance.now() - start).toFixed(0)} ms and synced to live device-risk feature store.`);
      setScanRes(data);
    } finally {
      setLoading(false);
    }
  }

  async function handleUrlAndLureScan() {
    setLoading(true);
    try {
      const fd = new FormData();
      fd.append("kind", "url");
      fd.append("lang", lang);
      fd.append("device_id", deviceId);
      fd.append("url", urlInput);
      const r = await fetch(`${API}/scan`, { method: "POST", body: fd });
      setScanRes(await r.json());
    } finally {
      setLoading(false);
    }
  }

  async function handleUpiCheck() {
    setLoading(true);
    try {
      const fd = new FormData();
      fd.append("upi_uri", upiUri);
      fd.append("expected_payee", expectedPayee);
      fd.append("claimed_utr", claimedUtr);
      fd.append("lang", lang);
      if (ssFile) fd.append("screenshot", ssFile);
      const r = await fetch(`${API}/v1/forensics/upi`, { method: "POST", body: fd });
      setUpiRes(await r.json());
    } finally {
      setLoading(false);
    }
  }

  async function handleMsmeTrust() {
    setLoading(true);
    try {
      const r = await fetch(`${API}/v1/trust/msme`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          business_name: msmeName,
          gstin,
          udyam_id: udyam,
          consent_granted: msmeConsent,
          lang,
        }),
      });
      setMsmeRes(await r.json());
    } finally {
      setLoading(false);
    }
  }

  async function handleRescuePack() {
    setLoading(true);
    try {
      const r = await fetch(`${API}/rescue/pack`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ scan_id: scanRes?.scan_id ?? null, user: rescueUser }),
      });
      setRescuePack(await r.json());
    } finally {
      setLoading(false);
    }
  }

  async function downloadRescuePdf() {
    const r = await fetch(`${API}/rescue/evidence.pdf`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ scan_id: scanRes?.scan_id ?? null, user: rescueUser }),
    });
    const blob = await r.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "apkshield-1930-evidence.pdf";
    a.click();
    URL.revokeObjectURL(url);
  }

  const verdictColor = (v: string) =>
    v === "malicious" || v === "hold"
      ? "border-rose-500/50 bg-rose-950/40 text-rose-200"
      : v === "suspicious" || v === "step_up"
      ? "border-amber-500/50 bg-amber-950/40 text-amber-200"
      : "border-emerald-500/50 bg-emerald-950/40 text-emerald-200";

  return (
    <main className="mx-auto max-w-5xl px-4 py-6">
      {/* Top Hero + Vernacular Switcher */}
      <div className="mb-6 flex flex-col justify-between gap-4 rounded-2xl border border-slate-800 bg-slate-900/70 p-6 md:flex-row md:items-center">
        <div>
          <h1 className="text-2xl font-bold text-white">{t.hero}</h1>
          <p className="mt-1 text-sm text-slate-400">{t.sub}</p>
        </div>
        <div className="flex items-center gap-2">
          {(["en", "hi", "kn"] as Lang[]).map((l) => (
            <button
              key={l}
              onClick={() => setLang(l)}
              className={`rounded-lg px-3 py-1.5 text-sm font-semibold transition ${
                lang === l
                  ? "bg-emerald-500 text-slate-950"
                  : "border border-slate-700 bg-slate-800 text-slate-300 hover:border-slate-500"
              }`}
            >
              {l === "en" ? "English" : l === "hi" ? "हिन्दी" : "ಕನ್ನಡ"}
            </button>
          ))}
        </div>
      </div>

      {/* Mode Tabs */}
      <div className="mb-5 flex flex-wrap gap-2">
        {[
          ["scan", t.tabScan],
          ["upi", t.tabUpi],
          ["msme", t.tabMsme],
          ["rescue", t.tabRescue],
        ].map(([k, label]) => (
          <button
            key={k}
            onClick={() => setTab(k as any)}
            className={`rounded-xl px-4 py-2 text-sm font-semibold transition ${
              tab === k
                ? "bg-cyan-500 text-slate-950"
                : "border border-slate-800 bg-slate-900 text-slate-300 hover:border-slate-600"
            }`}
          >
            {label}
          </button>
        ))}
      </div>

      {/* TAB 1: APK / URL / LURE SCANNER */}
      {tab === "scan" && (
        <section className="grid gap-6 md:grid-cols-2">
          <div className="space-y-4 rounded-2xl border border-slate-800 bg-slate-900/60 p-5">
            <div className="flex items-center justify-between">
              <h2 className="text-lg font-semibold text-white">On-Device &amp; Cloud APK / Lure Check</h2>
              <span className="rounded bg-slate-800 px-2 py-0.5 text-xs text-slate-400">Device: {deviceId}</span>
            </div>

            <div>
              <label className="text-xs font-medium text-slate-400">Device ID (HMAC-tokenised on server)</label>
              <input
                value={deviceId}
                onChange={(e) => setDeviceId(e.target.value)}
                className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
              />
            </div>

            <div>
              <label className="text-xs font-medium text-slate-400">WhatsApp / SMS Lure Text (optional)</label>
              <textarea
                rows={2}
                value={lureText}
                onChange={(e) => setLureText(e.target.value)}
                className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
              />
            </div>

            <div>
              <label className="text-xs font-medium text-slate-400">Upload APK File (never executed; deleted after scan)</label>
              <input
                type="file"
                accept=".apk"
                onChange={(e) => e.target.files?.[0] && handleApkUpload(e.target.files[0])}
                className="mt-1 block w-full text-sm text-slate-300 file:mr-3 file:rounded-lg file:border-0 file:bg-emerald-500/20 file:px-3 file:py-1.5 file:text-emerald-300"
              />
            </div>

            <div className="flex flex-wrap gap-2 pt-1">
              <button
                onClick={() => handleOnDeviceSim("fake_bank")}
                disabled={loading}
                className="rounded-lg bg-rose-500/20 px-3 py-2 text-xs font-semibold text-rose-200 ring-1 ring-rose-500/40 hover:bg-rose-500/30"
              >
                Simulate Fake SBI KYC APK (On-Device)
              </button>
              <button
                onClick={() => handleOnDeviceSim("genuine")}
                disabled={loading}
                className="rounded-lg bg-emerald-500/20 px-3 py-2 text-xs font-semibold text-emerald-200 ring-1 ring-emerald-500/40 hover:bg-emerald-500/30"
              >
                Simulate Genuine YONO SBI
              </button>
            </div>

            <div className="border-t border-slate-800 pt-3">
              <label className="text-xs font-medium text-slate-400">Suspicious Link / APK URL</label>
              <div className="mt-1 flex gap-2">
                <input
                  value={urlInput}
                  onChange={(e) => setUrlInput(e.target.value)}
                  className="flex-1 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
                />
                <button
                  onClick={handleUrlAndLureScan}
                  disabled={loading}
                  className="rounded-lg bg-cyan-500 px-3 py-2 text-xs font-bold text-slate-950 hover:bg-cyan-400"
                >
                  {t.scanUrl}
                </button>
              </div>
            </div>

            <label className="flex items-start gap-2 rounded-lg border border-slate-800 bg-slate-950/60 p-3 text-xs text-slate-300">
              <input
                type="checkbox"
                checked={consent}
                onChange={(e) => setConsent(e.target.checked)}
                className="mt-0.5 accent-emerald-500"
              />
              <span>{t.consentLabel}</span>
            </label>
          </div>

          <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-5">
            <h2 className="text-lg font-semibold text-white">Vernacular Verdict &amp; Voice Output</h2>
            {onDeviceNote && (
              <p className="mt-2 rounded-lg bg-slate-950 px-3 py-2 text-xs text-cyan-300">{onDeviceNote}</p>
            )}
            {!scanRes ? (
              <p className="mt-8 text-sm text-slate-500">
                Upload an APK, test a suspicious URL, or run one of the quick on-device simulations to see the explanation in{" "}
                {lang.toUpperCase()}.
              </p>
            ) : (
              <div className={`mt-4 rounded-xl border p-4 ${verdictColor(scanRes.verdict)}`}>
                <div className="flex items-center justify-between gap-2">
                  <span className="text-lg font-bold">{scanRes.explanation?.headline || scanRes.verdict}</span>
                  <span className="rounded-full bg-black/30 px-2.5 py-0.5 text-xs font-mono">
                    Score {scanRes.score}/100
                  </span>
                </div>
                <p className="mt-2 text-sm opacity-95">{scanRes.explanation?.action}</p>
                {scanRes.explanation?.reasons?.length > 0 && (
                  <ul className="mt-3 list-disc space-y-1 pl-5 text-sm">
                    {scanRes.explanation.reasons.map((r: string, i: number) => (
                      <li key={i}>{r}</li>
                    ))}
                  </ul>
                )}
                {scanRes.sandbox?.syscalls_and_hooks?.length > 0 && (
                  <div className="mt-3 rounded-lg bg-black/30 p-2.5 text-xs">
                    <div className="font-semibold text-slate-200">Behavioral Sandbox Trace (non-executed):</div>
                    {scanRes.sandbox.syscalls_and_hooks.map((h: any, idx: number) => (
                      <div key={idx} className="font-mono text-[11px] text-slate-300">
                        • {h.hook} → {h.behavior}
                      </div>
                    ))}
                  </div>
                )}
                <div className="mt-4 flex flex-wrap gap-2">
                  <button
                    onClick={() =>
                      speakText(
                        [scanRes.explanation?.headline, scanRes.explanation?.action, ...(scanRes.explanation?.reasons || [])].join(". ")
                      )
                    }
                    className="rounded-lg bg-white/15 px-3 py-1.5 text-xs font-semibold text-white hover:bg-white/25"
                  >
                    🔊 {t.listen}
                  </button>
                  {(scanRes.verdict === "malicious" || scanRes.verdict === "suspicious") && (
                    <button
                      onClick={() => setTab("rescue")}
                      className="rounded-lg bg-rose-500 px-3 py-1.5 text-xs font-bold text-white hover:bg-rose-400"
                    >
                      Open 5-Day Rescue Mode →
                    </button>
                  )}
                </div>
              </div>
            )}
          </div>
        </section>
      )}

      {/* TAB 2: UPI / QR / PAYMENT SCREENSHOT FORENSICS */}
      {tab === "upi" && (
        <section className="grid gap-6 md:grid-cols-2">
          <div className="space-y-4 rounded-2xl border border-slate-800 bg-slate-900/60 p-5">
            <h2 className="text-lg font-semibold text-white">UPI Collect, QR Tamper &amp; Screenshot Forensics (O4)</h2>
            <div>
              <label className="text-xs text-slate-400">UPI Deep Link / QR Decoded String</label>
              <input
                value={upiUri}
                onChange={(e) => setUpiUri(e.target.value)}
                className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
              />
            </div>
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="text-xs text-slate-400">Expected Merchant Name</label>
                <input
                  value={expectedPayee}
                  onChange={(e) => setExpectedPayee(e.target.value)}
                  className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
                />
              </div>
              <div>
                <label className="text-xs text-slate-400">Claimed 12-digit UTR</label>
                <input
                  value={claimedUtr}
                  onChange={(e) => setClaimedUtr(e.target.value)}
                  className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
                />
              </div>
            </div>
            <div>
              <label className="text-xs text-slate-400">Payment Screenshot (ELA tamper check, optional)</label>
              <input
                type="file"
                accept="image/*"
                onChange={(e) => setSsFile(e.target.files?.[0] || null)}
                className="mt-1 block w-full text-sm text-slate-300"
              />
            </div>
            <button
              onClick={handleUpiCheck}
              disabled={loading}
              className="w-full rounded-lg bg-cyan-500 py-2.5 text-sm font-bold text-slate-950 hover:bg-cyan-400"
            >
              {t.scanUpi}
            </button>
          </div>
          <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-5">
            <h2 className="text-lg font-semibold text-white">Forensic Result</h2>
            {!upiRes ? (
              <p className="mt-6 text-sm text-slate-500">Test a UPI collect request, tampered merchant QR, or payment screenshot.</p>
            ) : (
              <div className={`mt-4 rounded-xl border p-4 ${verdictColor(upiRes.verdict)}`}>
                <div className="flex items-center justify-between">
                  <span className="text-lg font-bold">{upiRes.explanation?.headline}</span>
                  <span className="font-mono text-xs">Risk {upiRes.score}/100</span>
                </div>
                <ul className="mt-2 list-disc space-y-1 pl-5 text-sm">
                  {(upiRes.explanation?.reasons || []).map((r: string, i: number) => (
                    <li key={i}>{r}</li>
                  ))}
                </ul>
                {upiRes.upi_analysis?.parsed && (
                  <pre className="mt-3 overflow-x-auto rounded bg-black/40 p-2 text-xs text-slate-300">
                    {JSON.stringify(upiRes.upi_analysis.parsed, null, 2)}
                  </pre>
                )}
              </div>
            )}
          </div>
        </section>
      )}

      {/* TAB 3: MSME TRUST BADGE */}
      {tab === "msme" && (
        <section className="grid gap-6 md:grid-cols-2">
          <div className="space-y-4 rounded-2xl border border-slate-800 bg-slate-900/60 p-5">
            <h2 className="text-lg font-semibold text-white">Verified MSME Trust Score (O7 — Mocked UIDAI / DigiLocker / ONDC)</h2>
            <input
              value={msmeName}
              onChange={(e) => setMsmeName(e.target.value)}
              placeholder="Business Name"
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
            />
            <div className="grid grid-cols-2 gap-3">
              <input
                value={gstin}
                onChange={(e) => setGstin(e.target.value)}
                placeholder="GSTIN"
                className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
              />
              <input
                value={udyam}
                onChange={(e) => setUdyam(e.target.value)}
                placeholder="Udyam ID"
                className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
              />
            </div>
            <label className="flex items-center gap-2 text-xs text-slate-300">
              <input
                type="checkbox"
                checked={msmeConsent}
                onChange={(e) => setMsmeConsent(e.target.checked)}
                className="accent-emerald-500"
              />
              Explicit DPDP Consent to query UIDAI eKYC, DigiLocker KYB &amp; ONDC seller metrics
            </label>
            <button
              onClick={handleMsmeTrust}
              disabled={loading}
              className="w-full rounded-lg bg-emerald-500 py-2.5 text-sm font-bold text-slate-950 hover:bg-emerald-400"
            >
              {t.genTrust}
            </button>
          </div>
          <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-5">
            <h2 className="text-lg font-semibold text-white">Verifiable Trust Badge</h2>
            {!msmeRes ? (
              <p className="mt-6 text-sm text-slate-500">Click verify to generate a consented MSME Trust Badge.</p>
            ) : msmeRes.detail ? (
              <p className="mt-4 text-sm text-rose-400">{msmeRes.detail}</p>
            ) : (
              <div className="mt-4 rounded-xl border border-emerald-500/40 bg-emerald-950/30 p-4">
                <div className="flex items-center justify-between">
                  <span className="text-xl font-bold text-emerald-300">{msmeRes.tier}</span>
                  <span className="rounded-full bg-emerald-500 px-3 py-1 text-sm font-bold text-slate-950">
                    {msmeRes.trust_score} / 100
                  </span>
                </div>
                <p className="mt-2 text-sm text-slate-200">{msmeRes.summary}</p>
                <div className="mt-3 grid grid-cols-2 gap-2 text-xs text-slate-300">
                  {Object.entries(msmeRes.breakdown || {}).map(([k, v]: any) => (
                    <div key={k} className="rounded bg-black/30 px-2.5 py-1.5">
                      {k}: <strong className="text-white">{v}</strong>
                    </div>
                  ))}
                </div>
                <div className="mt-3 font-mono text-[11px] text-emerald-400">
                  Badge Hash: {msmeRes.badge_hash} | Entity Token: {msmeRes.entity_token}
                </div>
              </div>
            )}
          </div>
        </section>
      )}

      {/* TAB 4: RESCUE MODE */}
      {tab === "rescue" && (
        <section className="grid gap-6 md:grid-cols-2">
          <div className="space-y-3 rounded-2xl border border-rose-500/30 bg-slate-900/70 p-5">
            <div className="flex items-center justify-between">
              <h2 className="text-lg font-bold text-rose-300">Rescue Mode — 5-Day RBI Reporting Window (O10)</h2>
              <span className="rounded bg-rose-500/20 px-2 py-0.5 text-xs font-bold text-rose-200">Helpline: 1930</span>
            </div>
            <div className="grid grid-cols-2 gap-2.5 text-sm">
              {Object.entries(rescueUser).map(([k, val]) => (
                <div key={k}>
                  <label className="text-[11px] uppercase text-slate-400">{k.replace("_", " ")}</label>
                  <input
                    value={val}
                    onChange={(e) => setRescueUser({ ...rescueUser, [k]: e.target.value })}
                    className="mt-0.5 w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-white"
                  />
                </div>
              ))}
            </div>
            <div className="flex gap-2 pt-2">
              <button
                onClick={handleRescuePack}
                className="flex-1 rounded-lg bg-rose-500 py-2 text-xs font-bold text-white hover:bg-rose-400"
              >
                {t.genRescue}
              </button>
              <button
                onClick={downloadRescuePdf}
                className="flex-1 rounded-lg border border-rose-400/50 bg-rose-950/50 py-2 text-xs font-bold text-rose-200 hover:bg-rose-900/50"
              >
                {t.dlPdf}
              </button>
            </div>
          </div>
          <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-5">
            <h2 className="text-lg font-semibold text-white">Pre-filled 1930 &amp; Bank Dispute Pack</h2>
            {!rescuePack ? (
              <p className="mt-6 text-sm text-slate-500">Generate a pre-filled 1930 cybercrime.gov.in &amp; bank dispute evidence pack.</p>
            ) : (
              <div className="mt-3 space-y-3 text-xs">
                <div className="rounded-lg border border-amber-500/40 bg-amber-950/30 p-3 text-amber-200">
                  <strong>RBI 5-Day Window:</strong> {rescuePack.rbi_window.days_remaining} days remaining (Deadline:{" "}
                  {new Date(rescuePack.rbi_window.rbi_5day_deadline).toLocaleDateString()})
                </div>
                <p className="rounded-lg bg-slate-950 p-3 text-slate-200">{rescuePack.bank_dispute_summary}</p>
                <ol className="list-decimal space-y-1 pl-5 text-slate-300">
                  {rescuePack.rescue_steps.map((s: string, i: number) => (
                    <li key={i}>{s}</li>
                  ))}
                </ol>
              </div>
            )}
          </div>
        </section>
      )}
    </main>
  );
}
