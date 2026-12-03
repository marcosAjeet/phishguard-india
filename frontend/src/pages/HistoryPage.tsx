import { useState } from 'react';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { format } from 'date-fns';
import { Search, Download, Trash2, ChevronLeft, ChevronRight, History } from 'lucide-react';
import { api } from '../services/api';
import { VerdictBadge } from '../components/ui/Badge';
import { LoadingOverlay } from '../components/ui/LoadingSpinner';
import { toast } from 'react-hot-toast';

interface HistoryItem {
  id: number;
  request_id: string;
  analysis_type: 'url' | 'message' | 'image';
  input_preview: string;
  verdict: 'safe' | 'suspicious' | 'phishing';
  risk_score: number;
  created_at: string;
}

interface HistoryResponse {
  items: HistoryItem[];
  total: number;
  page: number;
  page_size: number;
}

export function HistoryPage() {
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(20);
  const [analysisType, setAnalysisType] = useState<'url' | 'message' | ''>('');
  const [verdict, setVerdict] = useState<'safe' | 'suspicious' | 'phishing' | ''>('');
  const [search, setSearch] = useState('');
  const queryClient = useQueryClient();

  const { data, isLoading, error } = useQuery<HistoryResponse>({
    queryKey: ['history', page, pageSize, analysisType, verdict, search],
    queryFn: () => api.getHistory(page, pageSize, { analysisType: analysisType || undefined, verdict: verdict || undefined, search: search || undefined }),
    staleTime: 30000,
  });

  const deleteMutation = useMutation({
    mutationFn: (id: number) => api.deleteHistory(id),
    onSuccess: () => { toast.success('Record deleted'); queryClient.invalidateQueries({ queryKey: ['history'] }); },
    onError: () => toast.error('Failed to delete record'),
  });

  const clearMutation = useMutation({
    mutationFn: () => api.clearHistory(),
    onSuccess: () => { toast.success('History cleared'); queryClient.invalidateQueries({ queryKey: ['history'] }); },
    onError: () => toast.error('Failed to clear history'),
  });

  const handleDelete = (id: number, e: React.MouseEvent) => {
    e.stopPropagation();
    if (confirm('Delete this record from history?')) deleteMutation.mutate(id);
  };

  const handleExportCsv = () => {
    if (!data?.items?.length) { toast.error('No records to export'); return; }
    const headers = ['ID', 'RequestID', 'Type', 'Verdict', 'RiskScore', 'InputPreview', 'Timestamp'];
    const rows = data.items.map((i) => [i.id, i.request_id, i.analysis_type, i.verdict, i.risk_score, `"${i.input_preview.replace(/"/g, '""')}"`, i.created_at]);
    const csvContent = 'data:text/csv;charset=utf-8,' + [headers.join(','), ...rows.map((r) => r.join(','))].join('\n');
    const link = document.createElement('a');
    link.setAttribute('href', encodeURI(csvContent));
    link.setAttribute('download', `phishguard_audit_${Date.now()}.csv`);
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    toast.success('Exported CSV');
  };

  if (isLoading) return <LoadingOverlay message="Loading history..." />;
  if (error) return <LoadingOverlay message="Failed to load history" />;

  const totalPages = data ? Math.ceil(data.total / pageSize) : 1;

  return (
    <div className="space-y-6 animate-in">
      <div className="flex flex-col sm:flex-row sm:items-end sm:justify-between gap-4">
        <div>
          <h1 className="text-2xl sm:text-3xl font-medium tracking-tight">History</h1>
          <p className="text-sm text-ink-lightSecondary dark:text-ink-secondary mt-1">Past URL and message inspections ({data?.total || 0} recorded)</p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button type="button" onClick={() => clearMutation.mutate()} disabled={clearMutation.isPending || !data?.items?.length} className="btn-outline h-8 px-3 text-xs text-risk-phishing dark:text-risk-phishingDark">
            <Trash2 className="w-3.5 h-3.5" strokeWidth={1.5} /><span>Clear history</span>
          </button>
          <button type="button" onClick={handleExportCsv} disabled={!data?.items?.length} className="btn-secondary h-8 px-3 text-xs">
            <Download className="w-3.5 h-3.5 text-ink-lightMuted" strokeWidth={1.5} /><span>Export CSV</span>
          </button>
        </div>
      </div>

      <div className="card p-4 flex flex-col md:flex-row gap-3 items-center justify-between">
        <div className="relative w-full md:max-w-sm">
          <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-ink-lightMuted" strokeWidth={1.5} />
          <input type="text" placeholder="Search" value={search} onChange={(e) => { setSearch(e.target.value); setPage(1); }} className="input pl-9 h-9 text-xs" />
        </div>
        <div className="flex flex-wrap items-center gap-2 w-full md:w-auto">
          <select value={analysisType} onChange={(e) => { setAnalysisType(e.target.value as any); setPage(1); }} className="input w-auto h-9 text-xs py-1">
            <option value="">All surfaces</option><option value="url">URL</option><option value="message">Message</option>
          </select>
          <select value={verdict} onChange={(e) => { setVerdict(e.target.value as any); setPage(1); }} className="input w-auto h-9 text-xs py-1">
            <option value="">All verdicts</option><option value="safe">Safe</option><option value="suspicious">Suspicious</option><option value="phishing">Phishing</option>
          </select>
          <select value={pageSize} onChange={(e) => { setPageSize(Number(e.target.value)); setPage(1); }} className="input w-auto h-9 text-xs py-1">
            <option value="10">10 rows</option><option value="20">20 rows</option><option value="50">50 rows</option>
          </select>
        </div>
      </div>

      <div className="card overflow-hidden">
        <div className="card-header">
          <div className="flex items-center gap-2"><History className="w-4 h-4 text-ink-lightMuted" strokeWidth={1.5} /><h3 className="text-sm font-medium">Inspection log</h3></div>
          <span className="text-xs font-mono tabular-nums text-ink-lightMuted">Page {page} of {totalPages || 1}</span>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-ink-lightRaised/60 dark:bg-ink-raised/60 border-b text-ink-lightSecondary dark:text-ink-secondary">
              <tr>
                <th className="py-3 px-5 font-medium">Timestamp</th><th className="py-3 px-5 font-medium">Surface</th><th className="py-3 px-5 font-medium">Input</th><th className="py-3 px-5 font-medium">Score</th><th className="py-3 px-5 font-medium">Verdict</th><th className="py-3 px-5 font-medium text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y">
              {data?.items?.length ? data.items.map((item) => (
                <tr key={item.id} className="hover:bg-ink-lightRaised/40 dark:hover:bg-ink-raised/40">
                  <td className="py-3 px-5 font-mono tabular-nums text-ink-lightMuted whitespace-nowrap">{tryFormatDate(item.created_at)}</td>
                  <td className="py-3 px-5 font-mono text-ink-lightSecondary whitespace-nowrap">{item.analysis_type}</td>
                  <td className="py-3 px-5 max-w-md font-mono"><div className="truncate" title={item.input_preview}>{item.input_preview}</div></td>
                  <td className="py-3 px-5 whitespace-nowrap font-mono tabular-nums font-medium">{item.risk_score} / 100</td>
                  <td className="py-3 px-5 whitespace-nowrap"><VerdictBadge verdict={item.verdict} /></td>
                  <td className="py-3 px-5 text-right whitespace-nowrap">
                    <button type="button" onClick={(e) => handleDelete(item.id, e)} className="p-1.5 rounded-xs text-ink-lightMuted hover:text-risk-phishing"><Trash2 className="w-3.5 h-3.5" strokeWidth={1.5} /></button>
                  </td>
                </tr>
              )) : (
                <tr><td colSpan={6} className="py-12 text-center text-ink-lightMuted">No records match the current filters</td></tr>
              )}
            </tbody>
          </table>
        </div>
        {totalPages > 1 && (
          <div className="p-4 border-t flex items-center justify-between text-xs text-ink-lightMuted">
            <span className="tabular-nums">Showing {(page - 1) * pageSize + 1} to {Math.min(page * pageSize, data?.total || 0)} of {data?.total}</span>
            <div className="flex items-center gap-1.5">
              <button type="button" disabled={page <= 1} onClick={() => setPage((p) => Math.max(1, p - 1))} className="p-1.5 rounded-md border disabled:opacity-30"><ChevronLeft className="w-4 h-4" strokeWidth={1.5} /></button>
              <span className="font-mono tabular-nums px-2">{page} / {totalPages}</span>
              <button type="button" disabled={page >= totalPages} onClick={() => setPage((p) => Math.min(totalPages, p + 1))} className="p-1.5 rounded-md border disabled:opacity-30"><ChevronRight className="w-4 h-4" strokeWidth={1.5} /></button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}

function tryFormatDate(dateStr: string) {
  try { return format(new Date(dateStr), 'MMM d, yyyy HH:mm'); } catch { return dateStr; }
}

export default HistoryPage;
