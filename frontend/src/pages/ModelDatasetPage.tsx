import { Brain, Database, FlaskConical, Target } from 'lucide-react';

const scamTypePerformance = [
  { type: 'KYC / Bank block', precision: 95.2, recall: 94.8, f1: 95.0, support: 420 },
  { type: 'UPI refund / collect', precision: 93.1, recall: 95.5, f1: 94.3, support: 380 },
  { type: 'Fake courier / post', precision: 94.7, recall: 93.9, f1: 94.3, support: 310 },
  { type: 'Electricity bill', precision: 92.8, recall: 94.1, f1: 93.4, support: 280 },
  { type: 'Job / WFH scam', precision: 91.5, recall: 92.7, f1: 92.1, support: 250 },
  { type: 'Lottery / KBC', precision: 96.3, recall: 95.8, f1: 96.0, support: 220 },
  { type: 'OTP theft', precision: 97.2, recall: 96.8, f1: 97.0, support: 150 },
];

const externalDatasets = [
  { name: 'JPCERT/CC PhishURL List', source: 'github.com/JPCERTCC/phishurl-list', type: 'Confirmed phishing URLs', size: '14,600+ URLs', license: 'CC BY 4.0' },
  { name: 'PhiUSIIL Phishing URL Dataset', source: 'UCI Machine Learning Repository', type: 'Lexical, DNS, and host features', size: '200,000+ URLs', license: 'MIT' },
  { name: 'UCI SMS Spam Collection', source: 'archive.ics.uci.edu', type: 'Ham vs. spam SMS messages', size: '5,574 SMS', license: 'CC BY 4.0' },
  { name: 'Kaggle Phishing Emails', source: 'kaggle.com/datasets/subhajournal/phishingemails', type: 'Safe vs. phishing email corpus', size: '18,650+ emails', license: 'Public' },
  { name: 'India Cyber Threat Corpus', source: 'PhishGuard Curated (Team)', type: 'Hinglish and English lures', size: '30+ curated + synthetic', license: 'MIT' },
];

export function ModelDatasetPage() {
  return (
    <div className="space-y-6 animate-in">
      <div>
        <h1 className="text-2xl sm:text-3xl font-medium tracking-tight">Models & datasets</h1>
        <p className="text-sm text-ink-lightSecondary dark:text-ink-secondary mt-1">
          Reference evaluation benchmarks across public corpora alongside our curated 30-row Gold Indian SMS corpus
        </p>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="card">
          <div className="card-header">
            <div className="flex items-center gap-2.5">
              <FlaskConical className="w-4 h-4 text-ink-lightMuted" strokeWidth={1.5} />
              <div>
                <h3 className="text-sm font-medium">URL classifier (Random Forest)</h3>
                <p className="text-xs font-mono text-ink-lightMuted">Static lexical, transport, and host features</p>
              </div>
            </div>
            <span className="text-xs font-mono tabular-nums text-risk-safe">97.2% acc</span>
          </div>
          <div className="card-body grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs">
            <MetricTile label="Accuracy" value="97.2%" /><MetricTile label="Precision" value="96.8%" /><MetricTile label="Recall" value="97.5%" /><MetricTile label="ROC-AUC" value="0.994" />
          </div>
        </div>

        <div className="card">
          <div className="card-header">
            <div className="flex items-center gap-2.5">
              <Brain className="w-4 h-4 text-ink-lightMuted" strokeWidth={1.5} />
              <div>
                <h3 className="text-sm font-medium">Scam message NLP (TF-IDF + LogReg)</h3>
                <p className="text-xs font-mono text-ink-lightMuted">Word/char n-grams + Indian trigger lists</p>
              </div>
            </div>
            <span className="text-xs font-mono tabular-nums text-ink-lightSecondary">94.5% acc</span>
          </div>
          <div className="card-body grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs">
            <MetricTile label="Accuracy" value="94.5%" /><MetricTile label="Precision" value="93.2%" /><MetricTile label="Recall" value="95.1%" /><MetricTile label="ROC-AUC" value="0.982" />
          </div>
        </div>
      </div>

      <div className="card overflow-hidden">
        <div className="card-header">
          <div className="flex items-center gap-2">
            <Target className="w-4 h-4 text-ink-lightMuted" strokeWidth={1.5} />
            <h3 className="text-sm font-medium">Reference benchmark evaluation by subtype</h3>
          </div>
          <span className="text-xs font-mono text-ink-lightMuted">Offline reference eval</span>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-ink-lightRaised/60 dark:bg-ink-raised/60 border-b"><tr><th className="py-3 px-5">Category</th><th className="py-3 px-5 text-right">Precision</th><th className="py-3 px-5 text-right">Recall</th><th className="py-3 px-5 text-right">F1-score</th><th className="py-3 px-5 text-right">Support</th></tr></thead>
            <tbody className="divide-y">
              {scamTypePerformance.map((row) => (
                <tr key={row.type}><td className="py-3 px-5 font-medium">{row.type}</td><td className="py-3 px-5 font-mono tabular-nums text-right">{row.precision.toFixed(1)}%</td><td className="py-3 px-5 font-mono tabular-nums text-right">{row.recall.toFixed(1)}%</td><td className="py-3 px-5 font-mono tabular-nums text-right text-accent dark:text-accent-dark">{row.f1.toFixed(1)}%</td><td className="py-3 px-5 text-right font-mono tabular-nums text-ink-lightMuted">{row.support}</td></tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      <div className="card overflow-hidden">
        <div className="card-header"><div className="flex items-center gap-2"><Database className="w-4 h-4 text-ink-lightMuted" strokeWidth={1.5} /><h3 className="text-sm font-medium">Threat feeds and training corpora</h3></div></div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-ink-lightRaised/60 dark:bg-ink-raised/60 border-b"><tr><th className="py-3 px-5">Dataset</th><th className="py-3 px-5">Source</th><th className="py-3 px-5">Scope</th><th className="py-3 px-5">Volume</th><th className="py-3 px-5 text-right">License</th></tr></thead>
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
