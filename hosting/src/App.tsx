import { useState } from 'react';
import { ShieldCheck, Cpu, Cloud, Unlock, Send, Sparkles } from 'lucide-react';
import { getGenerativeModel, InferenceMode } from 'firebase/ai';
import { getFirebaseAI } from '../../src/firebase/config';

interface ChatTurn {
  id: string;
  role: 'user' | 'assistant';
  text: string;
}

const DEMO_SAMPLE =
  'Write a polite payment reminder to Siya for Rs. 5000 pending from Infotech since October.';

export default function App() {
  const [input, setInput] = useState(DEMO_SAMPLE);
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
          `Respond helpfully to this user request. IMPORTANT: Keep any bracketed placeholders like [PERSON_1], [AMOUNT_1], [ORG_1] verbatim in your reply so their local privacy extension can restore them.\n\nRequest: ${prompt}`
        );
        replyText = res.response.text();
      } catch {
        replyText = '';
      }
    }

    if (!replyText) {
      // Offline / unconfigured fallback demo responder that preserves bracketed placeholders
      const tokens = prompt.match(/\[[A-Z]+_\d+\]/g) || [];
      if (tokens.length > 0) {
        replyText = `Subject: Payment Follow-Up\n\nHi ${tokens[0] || '[PERSON_1]'},\n\nHope you're doing well. Following up on the pending invoice of ${tokens[1] || '[AMOUNT_1]'} with ${tokens[2] || '[ORG_1]'}. Please let us know when the transfer is scheduled.\n\nBest regards`;
      } else {
        replyText = `Here is a draft response to your prompt:\n\n"${prompt}"\n\nTip: Try masking sensitive entities with the ZeroLeak Chrome Extension before hitting Send so you can watch them auto-restore here!`;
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
              Two-layer prompt protection for Chrome: flag and mask secrets{' '}
              <strong className="text-emerald-300">on-device with Gemini Nano</strong>{' '}
              before they leave your browser, run an opt-in{' '}
              <strong className="text-sky-300">Cloud Mosaic Audit</strong> on masked
              placeholders only, and auto-restore original words locally in LLM replies.
            </p>
          </div>
        </header>

        {/* 3-Step Explainer */}
        <section className="grid md:grid-cols-3 gap-4">
          <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-5 space-y-2">
            <div className="flex items-center gap-2 text-emerald-400 font-semibold text-sm">
              <Cpu className="w-4 h-4" /> Step 1: On-Device Flag & Mask
            </div>
            <p className="text-xs text-slate-400 leading-relaxed">
              Gemini Nano + local rules detect names, currency, orgs, and API keys inside
              Chrome (0 bytes sent) and swap them into reversible tokens like{' '}
              <code>[PERSON_1]</code>.
            </p>
          </div>
          <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-5 space-y-2">
            <div className="flex items-center gap-2 text-sky-400 font-semibold text-sm">
              <Cloud className="w-4 h-4" /> Step 2: Opt-In Cloud Check
            </div>
            <p className="text-xs text-slate-400 leading-relaxed">
              With your consent, Firebase AI Logic sends only the masked text to Cloud
              Gemini to catch indirect re-identification clues and polish wording.
            </p>
          </div>
          <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-5 space-y-2">
            <div className="flex items-center gap-2 text-purple-400 font-semibold text-sm">
              <Unlock className="w-4 h-4" /> Step 3: Local Auto-Restore
            </div>
            <p className="text-xs text-slate-400 leading-relaxed">
              When the external LLM replies with <code>[PERSON_1]</code>, ZeroLeak
              restores original words locally right on your screen.
            </p>
          </div>
        </section>

        {/* Live AI Chat Sandbox for Testing the Extension */}
        <section className="rounded-2xl border border-slate-800 bg-slate-900/70 p-6 space-y-4">
          <div className="flex items-center justify-between flex-wrap gap-2">
            <div>
              <h2 className="text-base font-bold text-white flex items-center gap-2">
                <Sparkles className="w-4 h-4 text-emerald-400" />
                Live ZeroLeak Test Sandbox
              </h2>
              <p className="text-xs text-slate-400">
                Type directly in the chatbox below and click Send — ZeroLeak automatically
                pauses sensitive prompts, lets you mask locally or opt into Cloud Audit,
                and restores replies here!
              </p>
            </div>
            <button
              type="button"
              onClick={() => setInput(DEMO_SAMPLE)}
              className="text-xs text-emerald-400 hover:underline"
            >
              Reset Sample Prompt
            </button>
          </div>

          <div className="space-y-3 max-h-72 overflow-y-auto rounded-xl border border-slate-800 bg-slate-950 p-4">
            {messages.length === 0 ? (
              <p className="text-xs text-slate-500 text-center py-6">
                Conversation appears here. Mask the prompt below using ZeroLeak, then send!
              </p>
            ) : (
              messages.map((m) => (
                <div
                  key={m.id}
                  data-zeroleak-keep-masked={m.role === 'user' ? 'true' : undefined}
                  className={`rounded-xl p-3 text-xs whitespace-pre-wrap ${
                    m.role === 'user'
                      ? 'bg-slate-800/80 text-slate-200 ml-8 border border-slate-700'
                      : 'bg-emerald-950/30 text-slate-100 mr-8 border border-emerald-500/30'
                  }`}
                >
                  <div className="text-[10px] uppercase tracking-wider font-semibold mb-1 text-slate-400">
                    {m.role === 'user' ? 'Sent to LLM' : 'LLM Reply (Auto-Restored by ZeroLeak if Armed)'}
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
              placeholder="Write a prompt with sensitive details like names, amounts, or companies..."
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
