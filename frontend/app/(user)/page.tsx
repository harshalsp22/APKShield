"use client";
import { useState } from "react";
const API = process.env.NEXT_PUBLIC_API || "http://localhost:8000";

export default function Home() {
  const [lang, setLang] = useState("en");
  const [res, setRes] = useState<any>(null);
  const [consent, setConsent] = useState(false);

  async function scan(file: File) {
    const fd = new FormData();
    fd.append("kind", "apk"); fd.append("lang", lang); fd.append("consent_share", String(consent)); fd.append("file", file);
    setRes(await (await fetch(`${API}/scan`, { method: "POST", body: fd })).json());
  }
  const speak = () => { if (!res) return;
    const u = new SpeechSynthesisUtterance([res.explanation.headline, res.explanation.action, ...res.explanation.reasons].join(". "));
    u.lang = { en: "en-IN", hi: "hi-IN", kn: "kn-IN" }[lang] as string; speechSynthesis.speak(u); };

  return (<main className="p-6 max-w-xl mx-auto">
    <h1 className="text-2xl font-bold">APKShield</h1>
    <select value={lang} onChange={e => setLang(e.target.value)}><option value="en">English</option><option value="hi">हिन्दी</option><option value="kn">ಕನ್ನಡ</option></select>
    <label className="block my-3"><input type="checkbox" checked={consent} onChange={e => setConsent(e.target.checked)} /> Share anonymous indicators to protect others</label>
    <input type="file" accept=".apk" onChange={e => e.target.files && scan(e.target.files[0])} />
    {res && <div className="mt-4 border rounded p-4">
      <h2 className="text-xl font-semibold">{res.explanation.headline}</h2>
      <p>{res.explanation.action}</p>
      <ul className="list-disc ml-5">{res.explanation.reasons.map((r: string, i: number) => <li key={i}>{r}</li>)}</ul>
      <button onClick={speak}>🔊 Listen</button>
    </div>}
  </main>);
}
