import { useQuery } from '@tanstack/react-query';
import { Brain, Database, FlaskConical, Target, CheckCircle2, AlertCircle, RefreshCw } from 'lucide-react';
import { api, getApiErrorMessage } from '../services/api';

interface EvalMetrics {
  samples: number;
  accuracy: number;
  precision: number;
  recall: number;
  f1: number;
  pr_auc: number;
  roc_auc: number;
  brier_score: number;
  false_positive_rate: number;
}

interface EvaluationReport {
  evaluated_at: string;
  cv_folds: number;
  url_model: EvalMetrics;
  message_model: EvalMetrics;
  subtype_breakdown: Array<{ scam_subtype: string; support: number; recall?: number; accuracy?: number }>;
  promotion_gate: { min_pr_auc: number; max_fpr: number; passed: boolean };
}

const externalDatasets = [
  { name: 'JPCERT/CC PhishURL List', source: 'github.com/JPCERTCC/phishurl-list', type: 'Confirmed phishing URLs', size: '14,600+ URLs', license: 'CC BY 4.0' },
  { name: 'PhiUSIIL Phishing URL Dataset', source: 'UCI Machine Learning Repository', type: 'Lexical, DNS, and host features', size: '200,000+ URLs', license: 'MIT' },
  { name: 'UCI SMS Spam Collection', source: 'archive.ics.uci.edu', type: 'Ham vs. spam SMS messages', size: '5,574 SMS', license: 'CC BY 4.0' },
  { name: 'Kaggle Phishing Emails', source: 'kaggle.com/datasets/subhajournal/phishingemails', type: 'Safe vs. phishing email corpus', size: '18,650+ emails', license: 'Public' },
  { name: 'Indian Scam SMS (Audited HF)', source: 'huggingface.co/datasets/bhavya2910/indian-scam-sms-synthetic-audited', type: 'Multilingual en, hi, ta, te, bn, mr & Hinglish SMS', size: '1,580 SMS', license: 'CC BY 4.0' },
  { name: 'India Cyber Threat Gold Corpus', source: 'PhishGuard Medallion Pipeline', type: 'Curated + HF audited SMS & URLs + feedback', size: '1,700 messages + 120 URLs', license: 'MIT' },
];

const pct = (v?: number) => (typeof v === 'number' ? `${(v * 100).toFixed(1)}%` : '—');

export function ModelDatasetPage() {
  const { data: evalReport, isLoading, isError, error, refetch, isFetching } = useQuery<EvaluationReport>({
    queryKey: ['model-evaluation'],
    queryFn: () => api.getEvaluation(),
    staleTime: 5 * 60 * 1000,
  });

  const urlM = evalReport?.url_model;
  const msgM = evalReport?.message_model;
  const gatePassed = evalReport?.promotion_gate?.passed ?? false;
  const cvFolds = evalReport?.cv_folds ?? 5;
  const subtypes = evalReport?.subtype_breakdown || [];

  return (
    <div className="space-y-6 animate-in">
      <div className="flex flex-col sm:flex-row sm:items-end sm:justify-between gap-4">
        <div>
          <h1 className="text-2xl sm:text-3xl font-medium tracking-tight">Models & datasets</h1>
          <p className="text-sm text-ink-lightSecondary dark:text-ink-secondary mt-1">
            Live {cvFolds}-fold stratified cross-validation holdout metrics on Medallion Gold datasets
          </p>
        </div>
        {evalReport && (
          <span
            className={`inline-flex w-fit max-w-full flex-wrap items-center gap-1.5 px-3 py-1 rounded-xs border text-xs font-mono ${
              gatePassed
                ? 'border-risk-safe/30 text-risk-safe dark:text-risk-safeDark bg-risk-safe/10'
                : 'border-risk-suspicious/30 text-risk-suspicious dark:text-risk-suspiciousDark bg-risk-suspicious/10'
            }`}
          >
            {gatePassed ? <CheckCircle2 className="w-3.5 h-3.5 shrink-0" aria-hidden="true" /> : <AlertCircle className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />}
            Promotion gate: {gatePassed ? 'PASSED' : 'NEEDS WORK'} (PR-AUC &ge; {evalReport.promotion_gate.min_pr_auc})
          </span>
        )}
      </div>

      {isError && (
        <div className="card p-4 border-risk-phishing/30 flex flex-col sm:flex-row sm:items-center justify-between gap-3" role="alert">
          <div className="flex items-start gap-2.5 min-w-0">
            <AlertCircle className="w-4 h-4 text-risk-phishing dark:text-risk-phishingDark mt-0.5 shrink-0" strokeWidth={1.5} aria-hidden="true" />
            <div className="min-w-0">
              <p className="text-sm font-medium">Failed to load model evaluation metrics</p>
              <p className="text-xs font-mono text-ink-lightSecondary dark:text-ink-secondary truncate">
                {getApiErrorMessage(error, 'Unable to reach evaluation endpoint')}
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={() => refetch()}
            disabled={isFetching}
            className="btn-outline h-8 px-3 text-xs shrink-0 self-start sm:self-auto"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${isFetching ? 'animate-spin' : ''}`} strokeWidth={1.5} aria-hidden="true" />
            <span>Retry</span>
          </button>
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="card min-w-0">
          <div className="card-header">
            <div className="flex items-center gap-2.5 min-w-0">
              <FlaskConical className="w-4 h-4 text-ink-lightMuted shrink-0" strokeWidth={1.5} aria-hidden="true" />
              <div className="min-w-0">
                <h3 className="text-sm font-medium truncate">URL classifier (Calibrated Random Forest)</h3>
                <p className="text-xs font-mono text-ink-lightMuted truncate">18 PSL, entropy, IDN Punycode & typosquat features</p>
              </div>
            </div>
            <span className="text-xs font-mono tabular-nums text-risk-safe shrink-0 whitespace-nowrap">
              {isLoading ? 'Loading...' : `${pct(urlM?.pr_auc)} PR-AUC`}
            </span>
          </div>
          <div className="card-body grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs">
            <MetricTile label="Accuracy" value={pct(urlM?.accuracy)} />
            <MetricTile label="Precision" value={pct(urlM?.precision)} />
            <MetricTile label="Recall" value={pct(urlM?.recall)} />
            <MetricTile label="Brier" value={urlM ? urlM.brier_score.toFixed(4) : '—'} />
          </div>
        </div>

        <div className="card min-w-0">
          <div className="card-header">
            <div className="flex items-center gap-2.5 min-w-0">
              <Brain className="w-4 h-4 text-ink-lightMuted shrink-0" strokeWidth={1.5} aria-hidden="true" />
              <div className="min-w-0">
                <h3 className="text-sm font-medium truncate">Scam message NLP (Word+Char TF-IDF + LogReg)</h3>
                <p className="text-xs font-mono text-ink-lightMuted truncate">Word 1-2 + char_wb 3-5 n-grams · {msgM?.samples ?? 1700} Gold rows</p>
              </div>
            </div>
            <span className="text-xs font-mono tabular-nums text-ink-lightSecondary shrink-0 whitespace-nowrap">
              {isLoading ? 'Loading...' : `${pct(msgM?.pr_auc)} PR-AUC`}
            </span>
          </div>
          <div className="card-body grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs">
            <MetricTile label="Accuracy" value={pct(msgM?.accuracy)} />
            <MetricTile label="F1 Score" value={pct(msgM?.f1)} />
            <MetricTile label="ROC-AUC" value={msgM ? msgM.roc_auc.toFixed(3) : '—'} />
            <MetricTile label="FPR" value={pct(msgM?.false_positive_rate)} />
          </div>
        </div>
      </div>

      <div className="card overflow-hidden">
        <div className="card-header">
          <div className="flex items-center gap-2 min-w-0">
            <Target className="w-4 h-4 text-ink-lightMuted shrink-0" strokeWidth={1.5} aria-hidden="true" />
            <h3 className="text-sm font-medium truncate">Measured holdout performance by scam category</h3>
          </div>
          <span className="text-xs font-mono text-ink-lightMuted shrink-0 whitespace-nowrap">Stratified {cvFolds}-fold CV</span>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-ink-lightRaised/60 dark:bg-ink-raised/60 border-b">
              <tr>
                <th className="py-3 px-5">Category</th>
                <th className="py-3 px-5 text-right">Metric</th>
                <th className="py-3 px-5 text-right">Score</th>
                <th className="py-3 px-5 text-right">Gold Support</th>
              </tr>
            </thead>
            <tbody className="divide-y">
              {isLoading ? (
                <tr>
                  <td colSpan={4} className="py-8 text-center text-ink-lightMuted font-mono">
                    Loading subtype metrics...
                  </td>
                </tr>
              ) : subtypes.length === 0 ? (
                <tr>
                  <td colSpan={4} className="py-8 text-center text-ink-lightMuted">
                    No scam-subtype holdout metrics available
                  </td>
                </tr>
              ) : (
                subtypes.map((row) => (
                  <tr key={row.scam_subtype}>
                    <td className="py-3 px-5 font-medium capitalize">{row.scam_subtype.replace(/_/g, ' ')}</td>
                    <td className="py-3 px-5 font-mono text-right text-ink-lightMuted">{row.scam_subtype === 'benign' ? 'Specificity' : 'Recall'}</td>
                    <td className="py-3 px-5 font-mono tabular-nums text-right text-accent dark:text-accent-dark">
                      {pct(row.recall ?? row.accuracy)}
                    </td>
                    <td className="py-3 px-5 text-right font-mono tabular-nums text-ink-lightMuted">{row.support}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      <div className="card overflow-hidden">
        <div className="card-header">
          <div className="flex items-center gap-2">
            <Database className="w-4 h-4 text-ink-lightMuted" strokeWidth={1.5} aria-hidden="true" />
            <h3 className="text-sm font-medium">Threat feeds and training corpora</h3>
          </div>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-ink-lightRaised/60 dark:bg-ink-raised/60 border-b">
              <tr><th className="py-3 px-5">Dataset</th><th className="py-3 px-5">Source</th><th className="py-3 px-5">Scope</th><th className="py-3 px-5">Volume</th><th className="py-3 px-5 text-right">License</th></tr>
            </thead>
            <tbody className="divide-y">
              {externalDatasets.map((ds) => (
                <tr key={ds.name}><td className="py-3 px-5 font-medium">{ds.name}</td><td className="py-3 px-5 font-mono text-ink-lightMuted">{ds.source}</td><td className="py-3 px-5">{ds.type}</td><td className="py-3 px-5 font-mono tabular-nums">{ds.size}</td><td className="py-3 px-5 text-right font-mono text-ink-lightMuted">{ds.license}</td></tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}

function MetricTile({ label, value }: { label: string; value: string }) {
  return (
    <div className="p-3 rounded-md bg-ink-lightRaised/60 dark:bg-ink-raised/60 border">
      <span className="text-xs text-ink-lightMuted block">{label}</span>
      <span className="text-base font-medium font-mono tabular-nums mt-0.5 block">{value}</span>
    </div>
  );
}

export default ModelDatasetPage;
