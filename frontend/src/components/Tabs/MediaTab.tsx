import { useState } from 'react';
import type { Finding, MediaFrame } from '../../types';
import { buildSpecialistTools } from '../../lib/dorks';
import { safeHref } from '../../lib/classify';

interface Props {
  hasBackend: boolean;
  frames: MediaFrame[];
  contactSheet: string | null;
  findings: Finding[];
  onUpload: (file: File, opts: { ocr: boolean; maxFrames: number; sceneThreshold: number }) => void;
  onInvestigateFrameText: (query: string) => void;
  onAnalyzeMediaWithAI: (frameContext?: string) => void;
  onCompareHash: (h1: string, h2: string) => Promise<{ hamming_distance: number; similarity_pct: number; assessment: string } | null>;
}

export function MediaTab({
  hasBackend,
  frames,
  contactSheet,
  findings,
  onUpload,
  onInvestigateFrameText,
  onAnalyzeMediaWithAI,
  onCompareHash,
}: Props) {
  const [drag, setDrag] = useState(false);
  const [ocr, setOcr] = useState(true);
  const [maxFrames, setMaxFrames] = useState(12);
  const [sceneThreshold, setSceneThreshold] = useState(0.3);
  const [selectedFrame, setSelectedFrame] = useState<MediaFrame | null>(null);
  const [hashA, setHashA] = useState('');
  const [hashB, setHashB] = useState('');
  const [cmpResult, setCmpResult] = useState<string>('');

  const mediaFindings = findings.filter((f) =>
    ['mhash', 'exif', 'probe', 'frames', 'ocr', 'file'].includes(f.provider)
  );
  const visualTools = buildSpecialistTools('image', '');

  async function runCompare() {
    if (!/^[0-9a-fA-F]{16}$/.test(hashA.trim()) || !/^[0-9a-fA-F]{16}$/.test(hashB.trim())) {
      setCmpResult('Enter two 16-hex-character dHash values.');
      return;
    }
    const res = await onCompareHash(hashA.trim(), hashB.trim());
    if (res) {
      setCmpResult(`Hamming distance: ${res.hamming_distance}/64 · Similarity: ${res.similarity_pct}% (${res.assessment})`);
    }
  }

  return (
    <div className="space-y-4">
      <div className="glass-card rounded-xl p-4">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-3">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400">
            Image & Video Intelligence (No Face Recognition / Biometrics)
          </h3>
          <div className="flex flex-wrap items-center gap-3 text-xs text-slate-300">
            <label className="flex items-center gap-1.5">
              <input type="checkbox" checked={ocr} onChange={(e) => setOcr(e.target.checked)} />
              OCR
            </label>
            <label className="flex items-center gap-1.5">
              Max frames
              <input
                type="number"
                min={1}
                max={24}
                value={maxFrames}
                onChange={(e) => setMaxFrames(Number(e.target.value) || 12)}
                className="w-14 rounded border border-slate-700 bg-slate-900 px-2 py-0.5 text-xs"
              />
            </label>
            <label className="flex items-center gap-1.5">
              Scene thresh
              <input
                type="number"
                step={0.05}
                min={0.05}
                max={0.9}
                value={sceneThreshold}
                onChange={(e) => setSceneThreshold(Number(e.target.value) || 0.3)}
                className="w-16 rounded border border-slate-700 bg-slate-900 px-2 py-0.5 text-xs"
              />
            </label>
          </div>
        </div>

        <label
          onDragOver={(e) => {
            e.preventDefault();
            setDrag(true);
          }}
          onDragLeave={() => setDrag(false)}
          onDrop={(e) => {
            e.preventDefault();
            setDrag(false);
            const f = e.dataTransfer.files[0];
            if (f) onUpload(f, { ocr, maxFrames, sceneThreshold });
          }}
          className={`block cursor-pointer rounded-xl border-2 border-dashed p-8 text-center transition ${
            drag ? 'border-sky-400 bg-sky-500/10' : 'border-slate-700 hover:border-slate-500'
          }`}
        >
          <input
            type="file"
            accept="image/*,video/*"
            className="hidden"
            onChange={(e) => {
              const f = e.target.files?.[0];
              if (f) onUpload(f, { ocr, maxFrames, sceneThreshold });
            }}
          />
          <div className="text-sm font-medium text-slate-200">Drop an image or video here, or click to choose</div>
          <div className="mt-1 text-xs text-slate-400">
            {hasBackend
              ? 'Processed on your isolated backend for SHA-256, dHash, EXIF/GPS, OCR, ffprobe, scene-cut keyframes & contact sheet (max 100 MB).'
              : 'No backend URL set: processed locally in-browser (SHA-256, dimensions, aHash, interval frames).'}
          </div>
        </label>
      </div>

      {contactSheet && (
        <div className="glass-card rounded-xl p-4">
          <h3 className="mb-2 text-xs font-semibold uppercase tracking-wider text-slate-400">Generated Contact Sheet</h3>
          <img
            src={`data:image/jpeg;base64,${contactSheet}`}
            alt="Video contact sheet"
            className="max-h-96 rounded-lg border border-slate-800"
          />
        </div>
      )}

      {frames.length > 0 && (
        <div className="glass-card rounded-xl p-4">
          <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400">
              Extracted Keyframes ({frames.length}) — Click a frame to investigate
            </h3>
            <button
              onClick={() => onAnalyzeMediaWithAI()}
              className="rounded-lg border border-indigo-500/40 bg-indigo-500/15 px-3 py-1 text-xs text-indigo-200 hover:bg-indigo-500/25"
            >
              AI Contextual Scene Analysis
            </button>
          </div>
          <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 md:grid-cols-4">
            {frames.map((fr, idx) => {
              const active = selectedFrame?.t === fr.t && selectedFrame?.dhash === fr.dhash;
              return (
                <button
                  key={idx}
                  onClick={() => setSelectedFrame(fr)}
                  className={`overflow-hidden rounded-lg border text-left transition ${
                    active ? 'border-sky-400 ring-2 ring-sky-500/30' : 'border-slate-800 hover:border-slate-600'
                  }`}
                >
                  <img src={`data:image/jpeg;base64,${fr.jpeg_b64}`} alt={`Frame ${fr.t}s`} className="w-full object-cover" />
                  <div className="bg-slate-900/90 px-2 py-1 text-[11px] text-slate-300">
                    <span className="font-mono text-sky-300">{fr.t.toFixed(1)}s</span> · {fr.dhash.slice(0, 8)}…
                  </div>
                </button>
              );
            })}
          </div>

          {selectedFrame && (
            <div className="mt-4 rounded-xl border border-sky-500/30 bg-slate-900/80 p-3 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="font-semibold text-sky-200">
                  Selected Frame @ {selectedFrame.t.toFixed(2)}s · dHash <span className="font-mono">{selectedFrame.dhash}</span>
                </div>
                <div className="flex flex-wrap gap-2">
                  <a
                    href={`data:image/jpeg;base64,${selectedFrame.jpeg_b64}`}
                    download={`obsydra-frame-${selectedFrame.t.toFixed(1)}s.jpg`}
                    className="rounded border border-slate-700 bg-slate-800 px-2.5 py-1 text-slate-200 hover:border-sky-500/40"
                  >
                    Save Frame
                  </a>
                  <button
                    onClick={() => setHashA(selectedFrame.dhash)}
                    className="rounded border border-slate-700 bg-slate-800 px-2.5 py-1 text-slate-200 hover:border-sky-500/40"
                  >
                    Use dHash in Compare
                  </button>
                  {selectedFrame.ocr && (
                    <button
                      onClick={() => onInvestigateFrameText(selectedFrame.ocr!)}
                      className="rounded border border-sky-500/40 bg-sky-500/15 px-2.5 py-1 text-sky-200 hover:bg-sky-500/25"
                    >
                      Investigate OCR Text
                    </button>
                  )}
                  <button
                    onClick={() =>
                      onAnalyzeMediaWithAI(
                        `Selected frame at ${selectedFrame.t.toFixed(2)}s (dHash ${selectedFrame.dhash})${
                          selectedFrame.ocr ? `. OCR text: "${selectedFrame.ocr}"` : ''
                        }`
                      )
                    }
                    className="rounded border border-indigo-500/40 bg-indigo-500/15 px-2.5 py-1 text-indigo-200 hover:bg-indigo-500/25"
                  >
                    Ask AI About Frame
                  </button>
                </div>
              </div>
              {selectedFrame.ocr && (
                <p className="mt-2 rounded bg-slate-950/70 p-2 font-mono text-[11px] text-slate-300">
                  OCR: {selectedFrame.ocr}
                </p>
              )}
              <div className="mt-2 flex flex-wrap items-center gap-1.5">
                <span className="text-slate-400">Visual search (save frame & upload):</span>
                {visualTools.map(([name, url]) => (
                  <a
                    key={name}
                    href={safeHref(url)}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="rounded border border-slate-700 bg-slate-800/80 px-2 py-0.5 text-[11px] text-sky-300 hover:border-sky-500/40"
                  >
                    {name}
                  </a>
                ))}
              </div>
            </div>
          )}
        </div>
      )}

      <div className="glass-card rounded-xl p-4">
        <h3 className="mb-2 text-xs font-semibold uppercase tracking-wider text-slate-400">
          Duplicate Image / Frame Comparison (dHash Hamming Distance)
        </h3>
        <div className="flex flex-wrap items-center gap-2 text-xs">
          <input
            type="text"
            value={hashA}
            onChange={(e) => setHashA(e.target.value)}
            placeholder="dHash A (16 hex chars)"
            className="w-48 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 font-mono text-xs text-slate-200"
          />
          <input
            type="text"
            value={hashB}
            onChange={(e) => setHashB(e.target.value)}
            placeholder="dHash B (16 hex chars)"
            className="w-48 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 font-mono text-xs text-slate-200"
          />
          <button
            onClick={runCompare}
            className="rounded-lg border border-sky-500/40 bg-sky-500/15 px-3 py-1.5 text-sky-200 hover:bg-sky-500/25"
          >
            Compare Hashes
          </button>
          {cmpResult && <span className="text-sky-300">{cmpResult}</span>}
        </div>
      </div>

      {mediaFindings.length > 0 && (
        <div className="glass-card rounded-xl p-4">
          <h3 className="mb-2 text-xs font-semibold uppercase tracking-wider text-slate-400">
            Extracted Media Metadata & Hashes
          </h3>
          <div className="space-y-1 text-xs">
            {mediaFindings.map((f) => (
              <div key={f.id} className="flex flex-wrap justify-between gap-2 border-b border-slate-800/60 py-1.5">
                <span className="font-mono text-sky-300">{f.type}</span>
                <span className="max-w-xl break-all text-slate-100">{f.value}</span>
                <span className="text-slate-400">{f.source}</span>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
