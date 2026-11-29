import { useState } from 'react';
import { ShieldCheck, Cpu, Cloud, Unlock, Send, Sparkles, Briefcase, Code2, Scale } from 'lucide-react';
import { getGenerativeModel, InferenceMode } from 'firebase/ai';
import { getFirebaseAI } from '../../src/firebase/config';

interface ChatTurn {
  id: string;
  role: 'user' | 'assistant';
  text: string;
}

const USE_CASE_PRESETS = [
  {
    id: 'client-email',
    label: 'Client / HR Email',
    icon: Briefcase,
    prompt:
      'Write a polite payment reminder to Siya for Rs. 5000 pending from Infotech since October.',
  },
  {
    id: 'salary-analysis',
    label: 'Salary / HR Analysis',
    icon: Scale,
    prompt:
      'Siya works at Infotech in Bengaluru and makes Rs. 5000 per week as a junior QA contractor. Is this fair market pay, and how should I structure her appraisal?',
  },
  {
    id: 'dev-logs',
    label: 'Dev Bug & API Key',
    icon: Code2,
    prompt:
      'Debug why our webhook fails for client rahul@infotech.io with token sk-live-9876543210abcdef1234 when billing Rs. 5000.',
  },
];

export default function App() {
  const [input, setInput] = useState(USE_CASE_PRESETS[0].prompt);
  const [messages, setMessages] = useState<ChatTurn[]>([]);
  const [sending, setSending] = useState(false);

  const handleSendToDemoLlm = async () => {
    const prompt = input.trim();
    if (!prompt || sending) return;
    setSending(true);
    const userMsg: ChatTurn = { id: `u-${Date.now()}`, role: 'user', text: prompt };
    setMessages((prev) => [...prev, userMsg]);
    setInput('');

    let replyText = '';
    const ai = getFirebaseAI();

    if (ai) {
      try {
        const model = getGenerativeModel(ai, {
          mode: InferenceMode.PREFER_IN_CLOUD,
          inCloudParams: { model: 'gemini-3.5-flash-lite' },
        });
        const res = await model.generateContent(
          `Respond helpfully to this user request. IMPORTANT: Preserve any bracketed privacy placeholders like [PERSON_1], [AMOUNT_1 (~few thousand INR range)], [ORG_1 (IT services firm)] verbatim in your reply so their local extension can restore the original words.\n\nRequest: ${prompt}`
        );
        replyText = res.response.text();
      } catch {
        replyText = '';
      }
    }

    if (!replyText) {
      const tokens = prompt.match(/\[[A-Z]+_\d+(?:\s*\([^\]]*\))?\]/g) || [];
      if (tokens.length > 0) {
        replyText = `Here is your privacy-safe response:\n\nHi ${tokens[0] || '[PERSON_1]'},\n\nFollowing up regarding ${tokens[1] || '[AMOUNT_1]'} with ${tokens[2] || '[ORG_1]'}. Let us know the next steps.\n\nBest regards`;
      } else {
        replyText = `Draft response for:\n"${prompt}"\n\nTip: Make sure the ZeroLeak Chrome Extension is enabled so it intercepts sensitive prompts before sending!`;
      }
    }

    setMessages((prev) => [
      ...prev,
      { id: `a-${Date.now()}`, role: 'assistant', text: replyText },
    ]);
    setSending(false);
  };

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100">
      <div className="max-w-5xl mx-auto px-6 py-10 space-y-10">
        {/* Hero */}
        <header className="flex flex-col md:flex-row md:items-center justify-between gap-6 border-b border-slate-800 pb-8">
          <div className="space-y-3">
            <div className="inline-flex items-center gap-2 rounded-full border border-emerald-500/40 bg-emerald-500/10 px-3 py-1 text-xs font-semibold text-emerald-300">
              <ShieldCheck className="w-4 h-4" /> #BuildHybridAI 2026 • Firebase AI Logic
            </div>
            <h1 className="text-3xl md:text-4xl font-extrabold tracking-tight text-white">
              ZeroLeak — Hybrid AI Privacy Firewall
            </h1>
            <p className="text-slate-400 max-w-2xl text-sm md:text-base">
              Built for <strong>Client Ops, HR & Developers</strong> who copy-paste names,
              salaries, invoices, and API keys into AI chats. ZeroLeak masks identity{' '}
              <strong className="text-emerald-300">on-device with Gemini Nano</strong> while
              preserving safe domain context so LLM answers stay high-quality, offers an
              opt-in <strong className="text-sky-300">Cloud Mosaic Audit</strong>, and
              auto-restores replies locally.
            </p>
          </div>
        </header>

        {/* 3-Step Explainer */}
        <section className="grid md:grid-cols-3 gap-4">
          <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-5 space-y-2">
            <div className="flex items-center gap-2 text-emerald-400 font-semibold text-sm">
              <Cpu className="w-4 h-4" /> Step 1: Context-Rich Local Mask
            </div>
            <p className="text-xs text-slate-400 leading-relaxed">
              Gemini Nano + local guards mask <code>Infotech</code> →{' '}
              <code>[ORG_1 (IT services firm)]</code> so the LLM still understands domain &
              scale without seeing your real client or salary.
            </p>
          </div>
          <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-5 space-y-2">
            <div className="flex items-center gap-2 text-sky-400 font-semibold text-sm">
              <Cloud className="w-4 h-4" /> Step 2: Opt-In Cloud Audit
            </div>
            <p className="text-xs text-slate-400 leading-relaxed">
              With your consent, Firebase AI Logic sends only the masked text to Cloud Gemini
              to catch indirect re-identification clues and optimize phrasing.
            </p>
          </div>
          <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-5 space-y-2">
            <div className="flex items-center gap-2 text-purple-400 font-semibold text-sm">
              <Unlock className="w-4 h-4" /> Step 3: Local Auto-Restore
            </div>
            <p className="text-xs text-slate-400 leading-relaxed">
              When the external LLM replies with placeholders, ZeroLeak swaps them back into
              original words locally right on your screen.
            </p>
          </div>
        </section>

        {/* Live AI Chat Sandbox */}
        <section className="rounded-2xl border border-slate-800 bg-slate-900/70 p-6 space-y-4">
          <div className="flex items-center justify-between flex-wrap gap-3">
            <div>
              <h2 className="text-base font-bold text-white flex items-center gap-2">
                <Sparkles className="w-4 h-4 text-emerald-400" />
                Live ZeroLeak Test Sandbox
              </h2>
              <p className="text-xs text-slate-400">
                Pick a real-world scenario below and click Send — ZeroLeak intercepts leaks
                automatically before submission!
              </p>
            </div>
            <div className="flex flex-wrap gap-2">
              {USE_CASE_PRESETS.map((preset) => {
                const Icon = preset.icon;
                return (
                  <button
                    key={preset.id}
                    type="button"
                    onClick={() => setInput(preset.prompt)}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800/80 hover:border-emerald-500/60 px-2.5 py-1.5 text-xs font-medium text-slate-200 cursor-pointer"
                  >
                    <Icon className="w-3.5 h-3.5 text-emerald-400" />
                    {preset.label}
                  </button>
                );
              })}
            </div>
          </div>

          <div className="space-y-3 max-h-72 overflow-y-auto rounded-xl border border-slate-800 bg-slate-950 p-4">
            {messages.length === 0 ? (
              <p className="text-xs text-slate-500 text-center py-6">
                Conversation appears here. Click Send on any preset below to test ZeroLeak!
              </p>
            ) : (
              messages.map((m) => (
                <div
                  key={m.id}
                  data-zeroleak-keep-masked={m.role === 'user' ? 'true' : undefined}
                  data-zeroleak-output={m.role === 'assistant' ? 'true' : undefined}
                  className={`rounded-xl p-3 text-xs whitespace-pre-wrap ${
                    m.role === 'user'
                      ? 'bg-slate-800/80 text-slate-200 ml-8 border border-slate-700'
                      : 'bg-emerald-950/30 text-slate-100 mr-8 border border-emerald-500/30'
                  }`}
                >
                  <div className="text-[10px] uppercase tracking-wider font-semibold mb-1 text-slate-400">
                    {m.role === 'user'
                      ? 'Sent to LLM'
                      : 'LLM Reply (Auto-Restored Locally by ZeroLeak)'}
                  </div>
                  {m.text}
                </div>
              ))
            )}
          </div>

          <div className="flex gap-2">
            <textarea
              rows={3}
              value={input}
              onChange={(e) => setInput(e.target.value)}
              placeholder="Write a prompt with sensitive details like names, salaries, or API keys..."
              className="flex-1 rounded-xl border border-slate-700 bg-slate-950 p-3 text-sm text-white focus:border-emerald-500 focus:outline-none"
            />
            <button
              type="button"
              disabled={sending}
              onClick={handleSendToDemoLlm}
              className="rounded-xl bg-emerald-500 hover:bg-emerald-400 disabled:opacity-50 px-5 font-semibold text-slate-950 text-sm flex items-center gap-2 cursor-pointer"
            >
              <Send className="w-4 h-4" />
              {sending ? 'Sending...' : 'Send'}
            </button>
          </div>
        </section>
      </div>
    </div>
  );
}
