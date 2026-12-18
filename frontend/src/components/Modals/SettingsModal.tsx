import { useState } from 'react';
import type { AppConfig } from '../../types';

interface Props {
  open: boolean;
  onClose: () => void;
  cfg: AppConfig;
  onSave: (next: AppConfig) => void;
  onWipe: () => void;
}

export function SettingsModal({ open, onClose, cfg, onSave, onWipe }: Props) {
  const [draft, setDraft] = useState<AppConfig>(cfg);

  if (!open) return null;

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4 backdrop-blur-sm">
      <div className="glass-panel max-h-[85vh] w-full max-w-2xl overflow-y-auto rounded-2xl p-5 text-xs">
        <div className="mb-4 flex items-center justify-between border-b border-slate-800 pb-3">
          <h2 className="text-sm font-semibold uppercase tracking-wider text-sky-300">Workstation Settings</h2>
          <button onClick={onClose} className="rounded-lg px-2 py-1 text-slate-400 hover:bg-slate-800 hover:text-white">
            ✕
          </button>
        </div>

        <div className="space-y-3">
          <div>
            <label className="mb-1 block font-semibold text-slate-300">OSINT API URL (obsydra-api, HTTPS)</label>
            <input
              type="text"
              value={draft.backend}
              onChange={(e) => setDraft({ ...draft, backend: e.target.value })}
              placeholder="https://obsydra-api.onrender.com"
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-slate-100"
            />
          </div>

          <div>
            <label className="mb-1 block font-semibold text-slate-300">AI Backend URL (Cyber-AI-Backend, HTTPS)</label>
            <input
              type="text"
              value={draft.ai}
              onChange={(e) => setDraft({ ...draft, ai: e.target.value })}
              placeholder="https://your-ai-service.onrender.com"
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-slate-100"
            />
          </div>

          <div>
            <label className="mb-1 block font-semibold text-slate-300">OSINT API Token (optional, if OBSYDRA_API_TOKEN is set)</label>
            <input
              type="password"
              value={draft.token}
              onChange={(e) => setDraft({ ...draft, token: e.target.value })}
              autoComplete="off"
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-slate-100"
            />
          </div>

          <div>
            <label className="mb-1 block font-semibold text-slate-300">Auto-delete local investigations older than N days (0 = keep)</label>
            <input
              type="number"
              min={0}
              value={draft.ret}
              onChange={(e) => setDraft({ ...draft, ret: Math.max(0, Number(e.target.value) || 0) })}
              className="w-32 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-slate-100"
            />
          </div>

          <div>
            <label className="mb-1 block font-semibold text-slate-300">Custom username platforms (one per line: Name|https://site/{'{u}'})</label>
            <textarea
              rows={3}
              value={draft.custom}
              onChange={(e) => setDraft({ ...draft, custom: e.target.value })}
              className="w-full rounded-lg border border-slate-700 bg-slate-950 p-2.5 text-slate-100"
            />
          </div>

          <div className="space-y-2 pt-1">
            <label className="flex items-center gap-2 text-slate-300">
              <input
                type="checkbox"
                checked={draft.site}
                onChange={(e) => setDraft({ ...draft, site: e.target.checked })}
              />
              Let domain scans fetch target homepage &amp; security.txt (2 direct requests; default off = fully passive)
            </label>
            <label className="flex items-center gap-2 text-slate-300">
              <input
                type="checkbox"
                checked={draft.showGlobe}
                onChange={(e) => setDraft({ ...draft, showGlobe: e.target.checked })}
              />
              Show 3D Three.js intelligence globe &amp; particle network background
            </label>
            <label className="flex items-center gap-2 text-slate-300">
              <input
                type="checkbox"
                checked={draft.reducedMotion}
                onChange={(e) => setDraft({ ...draft, reducedMotion: e.target.checked })}
              />
              Reduced motion mode (disables globe rotation &amp; tab animations)
            </label>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-2 border-t border-slate-800 pt-4">
            <button
              onClick={() => {
                if (confirm('Delete all local OBSYDRA history and findings from this browser?')) {
                  onWipe();
                  onClose();
                }
              }}
              className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-1.5 text-rose-300 hover:bg-rose-500/20"
            >
              Delete All Local Data
            </button>
            <div className="flex gap-2">
              <button
                onClick={onClose}
                className="rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 text-slate-300"
              >
                Cancel
              </button>
              <button
                onClick={() => {
                  onSave(draft);
                  onClose();
                }}
                className="rounded-lg bg-sky-500 px-4 py-1.5 font-semibold text-slate-950 hover:bg-sky-400"
              >
                Save Settings
              </button>
            </div>
          </div>
          <p className="text-[11px] text-slate-400">
            No commercial API keys are stored in the browser. Keys belong strictly on the backend service.
          </p>
        </div>
      </div>
    </div>
  );
}
