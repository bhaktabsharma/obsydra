import type { Finding, Investigation } from '../../types';

interface ServerItem {
  id: string;
  input: string;
  types: string[];
  ts: string;
  saved: number;
  count: number;
}

interface Props {
  open: boolean;
  onClose: () => void;
  history: Investigation[];
  allFindings: Finding[];
  serverItems: ServerItem[] | null;
  onSelect: (inv: Investigation) => void;
  onDeleteLocal: (id: string) => void;
  onSaveServer: (id: string) => void;
  onRefreshServer: () => void;
  onLoadServer: (id: string) => void;
  onDeleteServer: (id: string) => void;
}

export function HistoryModal({
  open,
  onClose,
  history,
  allFindings,
  serverItems,
  onSelect,
  onDeleteLocal,
  onSaveServer,
  onRefreshServer,
  onLoadServer,
  onDeleteServer,
}: Props) {
  if (!open) return null;

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4 backdrop-blur-sm">
      <div className="glass-panel max-h-[85vh] w-full max-w-3xl overflow-y-auto rounded-2xl p-5">
        <div className="mb-4 flex items-center justify-between border-b border-slate-800 pb-3">
          <h2 className="text-sm font-semibold uppercase tracking-wider text-sky-300">
            Investigation History & Server Storage
          </h2>
          <button onClick={onClose} className="rounded-lg px-2 py-1 text-slate-400 hover:bg-slate-800 hover:text-white">
            ✕
          </button>
        </div>

        <div className="space-y-4 text-xs">
          <div>
            <h3 className="mb-2 font-semibold uppercase tracking-wider text-slate-400">
              Browser History ({history.length})
            </h3>
            {history.length ? (
              <div className="space-y-1.5">
                {history.map((h) => (
                  <div key={h.id} className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slate-900/60 px-3 py-2">
                    <button
                      onClick={() => {
                        onSelect(h);
                        onClose();
                      }}
                      className="text-left font-medium text-sky-300 hover:underline"
                    >
                      {h.input}{' '}
                      <span className="font-normal text-slate-400">
                        · {h.types.join(',')} · {h.ts.slice(0, 19)}Z · {allFindings.filter((f) => f.inv === h.id).length} findings
                      </span>
                    </button>
                    <div className="flex gap-2">
                      <button
                        onClick={() => onSaveServer(h.id)}
                        className="rounded border border-slate-700 bg-slate-800 px-2.5 py-1 text-slate-200 hover:border-sky-500/40"
                      >
                        Save to server
                      </button>
                      <button
                        onClick={() => onDeleteLocal(h.id)}
                        className="rounded border border-rose-500/30 bg-rose-500/10 px-2.5 py-1 text-rose-300 hover:bg-rose-500/20"
                      >
                        Delete
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            ) : (
              <p className="text-slate-400">No local investigations yet.</p>
            )}
          </div>

          <div className="border-t border-slate-800 pt-4">
            <div className="mb-2 flex items-center justify-between">
              <h3 className="font-semibold uppercase tracking-wider text-slate-400">
                Server Storage (Requires OBSYDRA_API_TOKEN)
              </h3>
              <button
                onClick={onRefreshServer}
                className="rounded border border-sky-500/40 bg-sky-500/15 px-2.5 py-1 text-sky-200 hover:bg-sky-500/25"
              >
                Refresh Server List
              </button>
            </div>
            {serverItems ? (
              serverItems.length ? (
                <div className="space-y-1.5">
                  {serverItems.map((x) => (
                    <div key={x.id} className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slate-900/60 px-3 py-2">
                      <span className="text-slate-200">
                        {x.input}{' '}
                        <span className="text-slate-400">
                          · {(x.types || []).join(',')} · {x.count} findings · {new Date((x.saved || 0) * 1000).toISOString().slice(0, 19)}Z
                        </span>
                      </span>
                      <div className="flex gap-2">
                        <button
                          onClick={() => {
                            onLoadServer(x.id);
                            onClose();
                          }}
                          className="rounded border border-slate-700 bg-slate-800 px-2.5 py-1 text-slate-200 hover:border-sky-500/40"
                        >
                          Load
                        </button>
                        <button
                          onClick={() => onDeleteServer(x.id)}
                          className="rounded border border-rose-500/30 bg-rose-500/10 px-2.5 py-1 text-rose-300 hover:bg-rose-500/20"
                        >
                          Delete
                        </button>
                      </div>
                    </div>
                  ))}
                </div>
              ) : (
                <p className="text-slate-400">Nothing stored on the server.</p>
              )
            ) : (
              <p className="text-slate-400">Click Refresh Server List to query backend storage.</p>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
