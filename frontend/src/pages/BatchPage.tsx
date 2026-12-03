import { useState, useCallback } from 'react';
import { useMutation } from '@tanstack/react-query';
import { FileText, Download, Loader2, XCircle, CheckCircle2, Upload, Table } from 'lucide-react';
import { api } from '../services/api';
import { Badge, VerdictBadge } from '../components/ui/Badge';
import { toast } from 'react-hot-toast';

interface BatchResultItem {
  index: number;
  input: string;
  analysis_type: 'url' | 'message';
  result?: { verdict: 'safe' | 'suspicious' | 'phishing'; risk_score: number; confidence: number; scam_subtype?: string; processing_time_ms: number };
  error?: string;
}

export function BatchPage() {
  const [file, setFile] = useState<File | null>(null);
  const [dragActive, setDragActive] = useState(false);
  const [results, setResults] = useState<BatchResultItem[]>([]);
  const [processing, setProcessing] = useState(false);
  const [activeTab, setActiveTab] = useState<'all' | 'safe' | 'suspicious' | 'phishing' | 'error'>('all');

  const analyzeMutation = useMutation({
    mutationFn: (items: Array<{ url?: string; message?: string }>) => api.analyzeBatch(items),
    onSuccess: (data) => { setResults(data.results); setProcessing(false); toast.success(`Batch complete: ${data.successful}/${data.total} processed`); },
    onError: (error: Error) => { setProcessing(false); toast.error(error.message || 'Batch analysis failed'); },
  });

  const handleAnalyze = useCallback(() => {
    if (!file) return;
    if (!file.name.endsWith('.csv')) { toast.error('Upload a CSV file'); return; }
    setProcessing(true);
    const reader = new FileReader();
    reader.onload = (e) => {
      const text = e.target?.result as string;
      const lines = text?.trim().split('\n') || [];
      if (lines.length < 2) { setProcessing(false); toast.error('CSV requires header + row'); return; }
      const headers = lines[0].split(',').map((h) => h.trim());
      const hasUrl = headers.includes('url');
      const hasMsg = headers.includes('message');
      if (!hasUrl && !hasMsg) { setProcessing(false); toast.error('CSV needs "url" or "message" column'); return; }
      const items: Array<{ url?: string; message?: string }> = [];
      for (let i = 1; i < lines.length; i++) {
        const vals = lines[i].split(',').map((v) => v.trim());
        const row: Record<string, string> = {};
        headers.forEach((h, idx) => { row[h] = vals[idx] || ''; });
        if (hasUrl && row.url) items.push({ url: row.url });
        else if (hasMsg && row.message) items.push({ message: row.message });
      }
      analyzeMutation.mutate(items);
    };
    reader.readAsText(file);
  }, [file, analyzeMutation]);

  const handleDownload = useCallback(() => {
    if (!results.length) return;
    const headers = ['index', 'input', 'type', 'verdict', 'risk_score', 'confidence', 'scam_subtype'];
    const rows = results.map((item, idx) => [idx, `"${item.input.replace(/"/g, '""')}"`, item.analysis_type, item.result?.verdict || 'ERROR', item.result?.risk_score ?? '', item.result?.confidence ?? '', item.result?.scam_subtype ?? '']);
    const blob = new Blob([[headers.join(','), ...rows.map((r) => r.join(','))].join('\n')], { type: 'text/csv;charset=utf-8;' });
    const link = document.createElement('a');
    link.href = URL.createObjectURL(blob);
    link.download = `phishguard_batch_${new Date().toISOString().slice(0, 10)}.csv`;
    link.click();
  }, [results]);

  return (
    <div className="space-y-6 animate-in">
      <div>
        <h1 className="text-2xl sm:text-3xl font-medium tracking-tight">Batch analysis</h1>
        <p className="text-sm text-ink-lightSecondary dark:text-ink-secondary mt-1">Upload a CSV file to classify up to 1,000 URLs or messages</p>
      </div>

      <div className="card p-5">
        <div
          className={`border border-dashed rounded-lg p-8 text-center cursor-pointer ${dragActive ? 'border-accent bg-accent/5' : 'bg-ink-lightRaised/40 dark:bg-ink-raised/40'}`}
          onDragOver={(e) => { e.preventDefault(); setDragActive(true); }}
          onDragLeave={() => setDragActive(false)}
          onDrop={(e) => { e.preventDefault(); setDragActive(false); if (e.dataTransfer.files?.[0]) setFile(e.dataTransfer.files[0]); }}
          onClick={() => document.getElementById('file-input')?.click()}
        >
          <input id="file-input" type="file" accept=".csv" className="hidden" onChange={(e) => e.target.files?.[0] && setFile(e.target.files[0])} />
          <div className="w-10 h-10 mx-auto mb-3 rounded-md bg-ink-lightCard dark:bg-ink-card border flex items-center justify-center">
            <Upload className="w-4 h-4 text-ink-lightMuted" strokeWidth={1.5} />
          </div>
          <p className="text-sm font-medium mb-1">Drop a CSV file here or click to browse</p>
          <p className="text-xs text-ink-lightMuted font-mono mb-3">Columns: url or message · Max 10 MB</p>
          {file && (
            <div className="inline-flex items-center gap-2 px-3 py-1.5 rounded-md bg-ink-lightCard dark:bg-ink-card border text-xs font-medium text-risk-safe">
              <CheckCircle2 className="w-3.5 h-3.5" strokeWidth={1.5} /><span>{file.name}</span>
            </div>
          )}
        </div>
        {file && !processing && (
          <div className="mt-4 flex gap-2 justify-center">
            <button type="button" onClick={handleAnalyze} className="btn-primary h-9 px-4 text-xs"><FileText className="w-3.5 h-3.5" strokeWidth={1.5} /><span>Analyze batch</span></button>
            <button type="button" onClick={() => setFile(null)} className="btn-outline h-9 px-3 text-xs text-risk-phishing"><XCircle className="w-3.5 h-3.5" strokeWidth={1.5} /><span>Remove</span></button>
          </div>
        )}
        {processing && <div className="mt-4 flex items-center justify-center gap-2 text-xs font-mono"><Loader2 className="w-4 h-4 animate-spin" /><span>Processing batch...</span></div>}
      </div>

      <div className="card overflow-hidden">
        <div className="card-header"><div className="flex items-center gap-2"><Table className="w-4 h-4 text-ink-lightMuted" strokeWidth={1.5} /><h3 className="text-sm font-medium">CSV schema</h3></div></div>
        <table className="w-full text-xs text-left">
          <thead className="bg-ink-lightRaised/60 dark:bg-ink-raised/60 border-b"><tr><th className="py-2.5 px-5 font-medium">Column</th><th className="py-2.5 px-5 font-medium">Description</th><th className="py-2.5 px-5 font-medium">Example</th></tr></thead>
          <tbody className="divide-y font-mono">
            <tr><td className="py-2.5 px-5 font-medium">url</td><td className="py-2.5 px-5 font-sans">Target website URL</td><td className="py-2.5 px-5 text-ink-lightMuted">https://onlinesbi.sbi.bank.in</td></tr>
            <tr><td className="py-2.5 px-5 font-medium">message</td><td className="py-2.5 px-5 font-sans">SMS or email text</td><td className="py-2.5 px-5 text-ink-lightMuted">Your power will disconnect tonight</td></tr>
          </tbody>
        </table>
      </div>

      {results.length > 0 && (
        <div className="card overflow-hidden">
          <div className="card-header flex-wrap gap-3">
            <h3 className="text-sm font-medium tabular-nums">Results ({results.length} items)</h3>
            <div className="flex items-center gap-2">
              <div className="inline-flex p-1 rounded-md bg-ink-lightRaised dark:bg-ink-raised border text-xs">
                {(['all', 'safe', 'suspicious', 'phishing', 'error'] as const).map((tab) => (
                  <button key={tab} type="button" onClick={() => setActiveTab(tab)} className={`px-2.5 py-1 rounded-xs font-medium capitalize ${activeTab === tab ? 'bg-ink-lightCard dark:bg-ink-card shadow-sm' : 'text-ink-lightSecondary'}`}>{tab}</button>
                ))}
              </div>
              <button type="button" onClick={handleDownload} className="btn-secondary h-8 px-3 text-xs"><Download className="w-3.5 h-3.5" strokeWidth={1.5} /><span>Export CSV</span></button>
            </div>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-ink-lightRaised/60 dark:bg-ink-raised/60 border-b"><tr><th className="py-3 px-5">#</th><th className="py-3 px-5">Type</th><th className="py-3 px-5">Input</th><th className="py-3 px-5">Verdict</th><th className="py-3 px-5">Score</th></tr></thead>
              <tbody className="divide-y">
                {results.filter((i) => activeTab === 'all' ? true : activeTab === 'error' ? !!i.error : i.result?.verdict === activeTab).map((item, idx) => (
                  <tr key={idx}>
                    <td className="py-3 px-5 font-mono tabular-nums">{idx + 1}</td>
                    <td className="py-3 px-5 font-mono">{item.analysis_type}</td>
                    <td className="py-3 px-5 font-mono max-w-sm truncate">{item.input}</td>
                    <td className="py-3 px-5">{item.error ? <Badge variant="phishing">Error</Badge> : <VerdictBadge verdict={item.result?.verdict || 'safe'} />}</td>
                    <td className="py-3 px-5 font-mono tabular-nums">{item.result?.risk_score ?? '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}

export default BatchPage;
